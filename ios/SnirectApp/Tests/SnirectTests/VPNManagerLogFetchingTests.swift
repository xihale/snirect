import Foundation
import NetworkExtension
import SnirectCore
import UniformTypeIdentifiers
import XCTest
@testable import Snirect

private final class LockedBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ value: Value) {
        self.value = value
    }

    func withLock<Result>(_ body: (inout Value) -> Result) -> Result {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}

@MainActor
private final class AsyncGate {
    private var isOpen = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func wait() async {
        guard !isOpen else { return }
        await withCheckedContinuation { continuation in
            waiters.append(continuation)
        }
    }

    func open() {
        guard !isOpen else { return }
        isOpen = true
        let pending = waiters
        waiters.removeAll()
        for waiter in pending {
            waiter.resume()
        }
    }
}

@MainActor
final class VPNManagerLogFetchingTests: XCTestCase {
    private func encodeDelta(_ delta: LogDelta) throws -> Data {
        try JSONEncoder().encode(delta)
    }

    func testConcurrentRefreshAndPollingCoalesceIntoSingleLogIPCRequest() async throws {
        let logRequestStarted = AsyncGate()
        let releaseLogRequest = AsyncGate()
        var sentCommands: [String] = []

        let deltaData = try encodeDelta(LogDelta(
            nextSeq: 2,
            generation: 1,
            reset: true,
            lines: [
                "12:00:01 [INFO] tunnel started",
                "12:00:02 [WARN] retrying upstream",
            ]
        ))

        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .connected,
            providerMessageSender: { command in
                sentCommands.append(command)
                if command.hasPrefix("logs:") {
                    logRequestStarted.open()
                    await releaseLogRequest.wait()
                    return deltaData
                }
                return nil
            },
            localClearLogsHandler: {},
            fallbackLogReader: { _ in "" }
        )
        defer { manager.setLogsVisible(false) }

        // Opening the logs tab starts immediate polling and issues the initial logs:<afterSeq> IPC.
        manager.setLogsVisible(true)
        await logRequestStarted.wait()

        // Concurrent manual refreshes while the initial fetch is in flight must coalesce.
        async let refresh1: Void = manager.refreshStatusAndLogs()
        async let refresh2: Void = manager.refreshStatusAndLogs()

        await Task.yield()
        await Task.yield()

        let logCommandsWhileInFlight = sentCommands.filter { $0.hasPrefix("logs:") }
        XCTAssertEqual(logCommandsWhileInFlight, ["logs:0"])

        releaseLogRequest.open()
        _ = await (refresh1, refresh2)

        let logCommandsAfterCompletion = sentCommands.filter { $0.hasPrefix("logs:") }
        XCTAssertEqual(logCommandsAfterCompletion, ["logs:0"])
        XCTAssertEqual(
            manager.logEntries.map(\.rawLine),
            [
                "12:00:01 [INFO] tunnel started",
                "12:00:02 [WARN] retrying upstream",
            ]
        )
    }

    func testStaleAndOutOfOrderNonResetLogDeltasAreIgnored() async throws {
        var sentCommands: [String] = []
        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .connected,
            providerMessageSender: { command in
                sentCommands.append(command)
                return try? JSONEncoder().encode(LogDelta(
                    nextSeq: 12,
                    generation: 1,
                    reset: false,
                    lines: []
                ))
            },
            localClearLogsHandler: {},
            fallbackLogReader: { _ in "" }
        )

        // Initial delta sets cursor to (generation: 1, nextSeq: 10).
        manager.applyLogDelta(LogDelta(
            nextSeq: 10,
            generation: 1,
            reset: true,
            lines: [
                "12:00:01 [INFO] line 1",
                "12:00:02 [WARN] line 2",
            ]
        ))
        XCTAssertEqual(manager.logEntries.count, 2)

        // Duplicate sequence (nextSeq == lastLogSeq) must be ignored.
        manager.applyLogDelta(LogDelta(
            nextSeq: 10,
            generation: 1,
            reset: false,
            lines: ["12:00:02 [WARN] line 2"]
        ))
        XCTAssertEqual(manager.logEntries.count, 2)

        // Out-of-order older sequence (nextSeq < lastLogSeq) must be ignored and must not regress cursor.
        manager.applyLogDelta(LogDelta(
            nextSeq: 8,
            generation: 1,
            reset: false,
            lines: ["12:00:00 [INFO] stale line"]
        ))
        XCTAssertEqual(manager.logEntries.count, 2)

        // Newer sequence appends cleanly with unique IDs.
        manager.applyLogDelta(LogDelta(
            nextSeq: 12,
            generation: 1,
            reset: false,
            lines: ["12:00:03 [ERROR] line 3"]
        ))
        XCTAssertEqual(
            manager.logEntries.map(\.rawLine),
            [
                "12:00:01 [INFO] line 1",
                "12:00:02 [WARN] line 2",
                "12:00:03 [ERROR] line 3",
            ]
        )
        XCTAssertEqual(Set(manager.logEntries.map(\.id)).count, 3)

        // Verify next IPC call advances from seq 12 (never regressed to 8 or 10).
        await manager.refreshStatusAndLogs()
        XCTAssertTrue(sentCommands.contains("logs:12"))

        // Explicit reset with a lower sequence is accepted and replaces entries.
        manager.applyLogDelta(LogDelta(
            nextSeq: 3,
            generation: 1,
            reset: true,
            lines: ["12:01:00 [INFO] after reset"]
        ))
        XCTAssertEqual(manager.logEntries.map(\.rawLine), ["12:01:00 [INFO] after reset"])

        // Generation change with a lower sequence is accepted and replaces entries.
        manager.applyLogDelta(LogDelta(
            nextSeq: 1,
            generation: 2,
            reset: false,
            lines: ["12:02:00 [INFO] new generation"]
        ))
        XCTAssertEqual(manager.logEntries.map(\.rawLine), ["12:02:00 [INFO] new generation"])
    }

    func testClearLogsInvalidatesInFlightLogFetch() async throws {
        let logRequestStarted = AsyncGate()
        let releaseLogRequest = AsyncGate()
        var sentCommands: [String] = []
        let localClearCount = LockedBox(0)

        let staleDeltaData = try encodeDelta(LogDelta(
            nextSeq: 5,
            generation: 1,
            reset: true,
            lines: [
                "12:00:01 [INFO] stale before clear 1",
                "12:00:02 [INFO] stale before clear 2",
            ]
        ))

        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .connected,
            providerMessageSender: { command in
                sentCommands.append(command)
                if command.hasPrefix("logs:") {
                    logRequestStarted.open()
                    await releaseLogRequest.wait()
                    return staleDeltaData
                }
                if command == "clearLogs" {
                    return Data("{\"ok\":true}".utf8)
                }
                return nil
            },
            localClearLogsHandler: {
                localClearCount.withLock { $0 += 1 }
            },
            fallbackLogReader: { _ in "" }
        )

        let inFlightRefresh = Task {
            await manager.refreshStatusAndLogs()
        }
        await logRequestStarted.wait()

        // Clear logs while the fetch is still awaiting IPC.
        await manager.clearLogs()

        // Now complete the stale in-flight fetch; its response must be discarded.
        releaseLogRequest.open()
        await inFlightRefresh.value

        XCTAssertTrue(sentCommands.contains("clearLogs"))
        XCTAssertEqual(localClearCount.withLock { $0 }, 1)
        XCTAssertTrue(manager.logEntries.isEmpty)
        XCTAssertEqual(manager.exportLogsText(), "")
    }

    func testExportLogsTextAndTransferableDocumentBuildOnDemand() async throws {
        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .connected,
            localClearLogsHandler: {},
            fallbackLogReader: { _ in "" }
        )

        manager.applyLogDelta(LogDelta(
            nextSeq: 3,
            generation: 1,
            reset: true,
            lines: [
                "12:00:01 [INFO] alpha",
                "12:00:02 [WARN] beta",
                "12:00:03 [ERROR] gamma",
            ]
        ))

        let expectedText = [
            "12:00:01 [INFO] alpha",
            "12:00:02 [WARN] beta",
            "12:00:03 [ERROR] gamma",
        ].joined(separator: "\n")

        XCTAssertEqual(manager.exportLogsText(), expectedText)

        let exportBuildCount = LockedBox(0)
        let document = LogExportDocument { [manager] in
            exportBuildCount.withLock { $0 += 1 }
            return manager.exportLogsText()
        }

        // Creating the Transferable wrapper must not eagerly build the export string.
        XCTAssertEqual(exportBuildCount.withLock { $0 }, 0)

        // Transferable.exported(as:) requires iOS 18.2; all assertions above run on every
        // supported runtime, and the CI simulator (iOS 18.x) takes this full path.
        guard #available(iOS 18.2, *) else { return }
        let exportedData = try await document.exported(as: .plainText)
        let exportedText = String(data: exportedData, encoding: .utf8)
        XCTAssertEqual(exportBuildCount.withLock { $0 }, 1)
        XCTAssertEqual(exportedText, expectedText)
    }

    func testRollingCapTrimsLogEntriesTo500() {
        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .connected,
            localClearLogsHandler: {},
            fallbackLogReader: { _ in "" }
        )

        let initialLines = (1...400).map { "12:00:00 [INFO] line \($0)" }
        let appendedLines = (401...600).map { "12:00:01 [INFO] line \($0)" }

        manager.applyLogDelta(LogDelta(
            nextSeq: 400,
            generation: 1,
            reset: true,
            lines: initialLines
        ))
        manager.applyLogDelta(LogDelta(
            nextSeq: 600,
            generation: 1,
            reset: false,
            lines: appendedLines
        ))

        XCTAssertEqual(manager.logEntries.count, 500)
        XCTAssertEqual(manager.logEntries.first?.rawLine, "12:00:00 [INFO] line 101")
        XCTAssertEqual(manager.logEntries.last?.rawLine, "12:00:01 [INFO] line 600")
        XCTAssertEqual(manager.exportLogsText().split(separator: "\n").count, 500)
    }

    func testFallbackToLegacyLogsAndDiskReader() async {
        // 1) Legacy "logs" IPC fallback when "logs:<afterSeq>" returns nil.
        var commands: [String] = []
        let legacyManager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .connected,
            providerMessageSender: { command in
                commands.append(command)
                if command == "logs" {
                    return Data("12:00:01 [INFO] legacy ipc line".utf8)
                }
                return nil
            },
            localClearLogsHandler: {},
            fallbackLogReader: { _ in "12:00:00 [WARN] disk fallback" }
        )

        await legacyManager.refreshStatusAndLogs()
        XCTAssertTrue(commands.contains("logs:0"))
        XCTAssertTrue(commands.contains("logs"))
        XCTAssertEqual(legacyManager.logEntries.map(\.rawLine), ["12:00:01 [INFO] legacy ipc line"])

        // 2) Disk fallback when both IPC commands return nil.
        let diskFallbackManager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .connected,
            providerMessageSender: { _ in nil },
            localClearLogsHandler: {},
            fallbackLogReader: { maxLines in
                XCTAssertEqual(maxLines, 250)
                return "12:00:02 [ERROR] disk fallback line"
            }
        )

        await diskFallbackManager.refreshStatusAndLogs()
        XCTAssertEqual(diskFallbackManager.logEntries.map(\.rawLine), ["12:00:02 [ERROR] disk fallback line"])

        // 3) Disconnected state uses fallbackLogReader without sending IPC.
        var disconnectedCommands: [String] = []
        let disconnectedManager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .disconnected,
            providerMessageSender: { command in
                disconnectedCommands.append(command)
                return nil
            },
            localClearLogsHandler: {},
            fallbackLogReader: { maxLines in
                XCTAssertEqual(maxLines, 250)
                return "12:00:03 [INFO] offline fallback line"
            }
        )

        await disconnectedManager.refreshStatusAndLogs()
        XCTAssertTrue(disconnectedCommands.isEmpty)
        XCTAssertEqual(disconnectedManager.logEntries.map(\.rawLine), ["12:00:03 [INFO] offline fallback line"])
    }

    func testLogFilterCacheRecomputesOnlyWhenInputsChange() {
        var entries = LogParser.parseLines([
            "12:00:01 [INFO] connected to proxy",
            "12:00:02 [WARN] dns timeout",
            "12:00:03 [ERROR] dial timeout",
        ])

        var cache = LogFilterCache()
        XCTAssertFalse(cache.hasComputed)

        // Initial compute
        let initial = cache.update(entries: entries, query: "", filter: nil)
        XCTAssertTrue(cache.hasComputed)
        XCTAssertEqual(cache.recomputationCount, 1)
        XCTAssertEqual(initial.count, 3)

        // Repeated call with unchanged inputs must not recompute
        let repeated = cache.update(entries: entries, query: "", filter: nil)
        XCTAssertEqual(cache.recomputationCount, 1)
        XCTAssertEqual(repeated, initial)

        // Changing level filter recomputes
        let errorsOnly = cache.update(entries: entries, query: "", filter: .error)
        XCTAssertEqual(cache.recomputationCount, 2)
        XCTAssertEqual(errorsOnly.map(\.rawLine), ["12:00:03 [ERROR] dial timeout"])

        // Unchanged with filter active does not recompute
        _ = cache.update(entries: entries, query: "", filter: .error)
        XCTAssertEqual(cache.recomputationCount, 2)

        // Changing query recomputes (case-insensitive)
        let timeoutWarningsAndErrors = cache.update(entries: entries, query: "TIMEOUT", filter: nil)
        XCTAssertEqual(cache.recomputationCount, 3)
        XCTAssertEqual(timeoutWarningsAndErrors.count, 2)

        // Appending new log entry recomputes
        entries.append(contentsOf: LogParser.parseLines(["12:00:04 [ERROR] second timeout"], startingID: 3))
        let updated = cache.update(entries: entries, query: "TIMEOUT", filter: nil)
        XCTAssertEqual(cache.recomputationCount, 4)
        XCTAssertEqual(updated.count, 3)
    }
}
