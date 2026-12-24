import CoreTelephony
import Foundation
import SnirectCore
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

private final class MockCellularDataStateProvider: CellularDataStateProviding {
    var restrictedState: CTCellularDataRestrictedState
    var onRestrictedStateDidUpdate: ((CTCellularDataRestrictedState) -> Void)?

    init(restrictedState: CTCellularDataRestrictedState) {
        self.restrictedState = restrictedState
    }

    func simulateUpdate(_ newState: CTCellularDataRestrictedState) {
        restrictedState = newState
        onRestrictedStateDidUpdate?(newState)
    }
}

private enum MockProbeError: Error {
    case offline
}

@MainActor
final class VPNManagerWirelessProbeTests: XCTestCase {
    private func makeIsolatedDefaults() throws -> (UserDefaults, String) {
        let suiteName = "com.xihale.snirect.tests.wirelessprobe.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        return (defaults, suiteName)
    }

    private func waitUntil(
        timeoutNanoseconds: UInt64 = 1_000_000_000,
        condition: @MainActor () -> Bool
    ) async {
        let deadline = DispatchTime.now().uptimeNanoseconds + timeoutNanoseconds
        while !condition() && DispatchTime.now().uptimeNanoseconds < deadline {
            await Task.yield()
        }
    }

    func testSkipsProbeWhenCellularDataIsNotRestricted() async throws {
        let (defaults, suiteName) = try makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let probeCount = LockedBox(0)
        let provider = MockCellularDataStateProvider(restrictedState: .notRestricted)
        let manager = VPNManager(
            autoInitialize: false,
            settingsDefaults: defaults,
            cellularDataStateProvider: provider,
            wirelessProbeExecutor: { _ in
                probeCount.withLock { $0 += 1 }
            }
        )

        let task = manager.triggerWirelessDataPermissionAsync()
        XCTAssertNil(task)
        XCTAssertEqual(probeCount.withLock { $0 }, 0)
        XCTAssertTrue(defaults.bool(forKey: VPNManager.wirelessProbeCompletedDefaultsKey))
    }

    func testProbesOnceWhenStateIsUnknownAndPersistsAcrossLaunches() async throws {
        let (defaults, suiteName) = try makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let requests = LockedBox<[URLRequest]>([])
        let provider = MockCellularDataStateProvider(restrictedState: .restrictedStateUnknown)
        let manager = VPNManager(
            autoInitialize: false,
            settingsDefaults: defaults,
            cellularDataStateProvider: provider,
            wirelessProbeExecutor: { request in
                requests.withLock { $0.append(request) }
            }
        )

        let firstTask = manager.triggerWirelessDataPermissionAsync()
        XCTAssertNotNil(firstTask)
        await firstTask?.value

        let recorded = requests.withLock { $0 }
        XCTAssertEqual(recorded.count, 1)
        XCTAssertEqual(recorded.first?.url?.absoluteString, "https://captive.apple.com/hotspot-detect.html")
        XCTAssertEqual(recorded.first?.httpMethod, "HEAD")
        XCTAssertEqual(recorded.first?.cachePolicy, .reloadIgnoringLocalCacheData)
        XCTAssertTrue(defaults.bool(forKey: VPNManager.wirelessProbeCompletedDefaultsKey))

        // Subsequent trigger on the same manager skips the probe.
        XCTAssertNil(manager.triggerWirelessDataPermissionAsync())
        XCTAssertEqual(requests.withLock { $0.count }, 1)

        // A fresh VPNManager instance sharing the same UserDefaults also skips.
        let relaunchedProvider = MockCellularDataStateProvider(restrictedState: .restrictedStateUnknown)
        let relaunchedManager = VPNManager(
            autoInitialize: false,
            settingsDefaults: defaults,
            cellularDataStateProvider: relaunchedProvider,
            wirelessProbeExecutor: { request in
                requests.withLock { $0.append(request) }
            }
        )
        XCTAssertNil(relaunchedManager.triggerWirelessDataPermissionAsync())
        XCTAssertEqual(requests.withLock { $0.count }, 1)
    }

    func testRetriesAfterProbeErrorUntilProbeSucceeds() async throws {
        let (defaults, suiteName) = try makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let shouldFail = LockedBox(true)
        let probeCount = LockedBox(0)
        let provider = MockCellularDataStateProvider(restrictedState: .restrictedStateUnknown)
        let manager = VPNManager(
            autoInitialize: false,
            settingsDefaults: defaults,
            cellularDataStateProvider: provider,
            wirelessProbeExecutor: { _ in
                probeCount.withLock { $0 += 1 }
                if shouldFail.withLock({ $0 }) {
                    throw MockProbeError.offline
                }
            }
        )

        // First attempt fails (e.g. offline): flag must not be persisted.
        let failedTask = manager.triggerWirelessDataPermissionAsync()
        XCTAssertNotNil(failedTask)
        await failedTask?.value

        XCTAssertEqual(probeCount.withLock { $0 }, 1)
        XCTAssertFalse(defaults.bool(forKey: VPNManager.wirelessProbeCompletedDefaultsKey))

        // Second attempt succeeds: flag is persisted and subsequent attempts skip.
        shouldFail.withLock { $0 = false }
        let retryTask = manager.triggerWirelessDataPermissionAsync()
        XCTAssertNotNil(retryTask)
        await retryTask?.value

        XCTAssertEqual(probeCount.withLock { $0 }, 2)
        XCTAssertTrue(defaults.bool(forKey: VPNManager.wirelessProbeCompletedDefaultsKey))

        XCTAssertNil(manager.triggerWirelessDataPermissionAsync())
        XCTAssertEqual(probeCount.withLock { $0 }, 2)
    }

    func testClearsPersistedFlagAndReprobesWhenRestricted() async throws {
        let (defaults, suiteName) = try makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        // Simulate a prior successful probe persisted in UserDefaults.
        defaults.set(true, forKey: VPNManager.wirelessProbeCompletedDefaultsKey)

        let probeCount = LockedBox(0)
        let provider = MockCellularDataStateProvider(restrictedState: .restricted)
        let manager = VPNManager(
            autoInitialize: false,
            settingsDefaults: defaults,
            cellularDataStateProvider: provider,
            wirelessProbeExecutor: { _ in
                probeCount.withLock { $0 += 1 }
                throw MockProbeError.offline
            }
        )

        let task = manager.triggerWirelessDataPermissionAsync()
        XCTAssertNotNil(task)
        XCTAssertFalse(defaults.bool(forKey: VPNManager.wirelessProbeCompletedDefaultsKey))
        await task?.value

        XCTAssertEqual(probeCount.withLock { $0 }, 1)
        XCTAssertFalse(defaults.bool(forKey: VPNManager.wirelessProbeCompletedDefaultsKey))
    }

    func testNotifierUpdatesPersistedFlagForNotRestrictedAndRestricted() async throws {
        let (defaults, suiteName) = try makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let probeCount = LockedBox(0)
        let provider = MockCellularDataStateProvider(restrictedState: .restrictedStateUnknown)
        let manager = VPNManager(
            autoInitialize: false,
            settingsDefaults: defaults,
            cellularDataStateProvider: provider,
            wirelessProbeExecutor: { _ in
                probeCount.withLock { $0 += 1 }
                throw MockProbeError.offline
            }
        )

        // CoreTelephony notifier reports .notRestricted -> flag becomes true.
        provider.simulateUpdate(.notRestricted)
        await waitUntil {
            defaults.bool(forKey: VPNManager.wirelessProbeCompletedDefaultsKey)
        }
        XCTAssertTrue(defaults.bool(forKey: VPNManager.wirelessProbeCompletedDefaultsKey))

        // Even if state later reads .restrictedStateUnknown, persisted flag skips probe.
        provider.restrictedState = .restrictedStateUnknown
        XCTAssertNil(manager.triggerWirelessDataPermissionAsync())
        XCTAssertEqual(probeCount.withLock { $0 }, 0)

        // CoreTelephony notifier reports .restricted -> flag is cleared.
        provider.simulateUpdate(.restricted)
        await waitUntil {
            !defaults.bool(forKey: VPNManager.wirelessProbeCompletedDefaultsKey)
        }
        XCTAssertFalse(defaults.bool(forKey: VPNManager.wirelessProbeCompletedDefaultsKey))

        let task = manager.triggerWirelessDataPermissionAsync()
        XCTAssertNotNil(task)
        await task?.value
        XCTAssertEqual(probeCount.withLock { $0 }, 1)
    }

    func testDeduplicatesConcurrentInFlightProbes() async throws {
        let (defaults, suiteName) = try makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let (gateStream, gateContinuation) = AsyncStream<Void>.makeStream()
        let probeCount = LockedBox(0)
        let provider = MockCellularDataStateProvider(restrictedState: .restrictedStateUnknown)
        let manager = VPNManager(
            autoInitialize: false,
            settingsDefaults: defaults,
            cellularDataStateProvider: provider,
            wirelessProbeExecutor: { _ in
                probeCount.withLock { $0 += 1 }
                var iterator = gateStream.makeAsyncIterator()
                _ = await iterator.next()
            }
        )

        let firstTask = manager.triggerWirelessDataPermissionAsync()
        let secondTask = manager.triggerWirelessDataPermissionAsync()
        XCTAssertNotNil(firstTask)
        XCTAssertNotNil(secondTask)

        gateContinuation.yield()
        gateContinuation.finish()

        await firstTask?.value
        await secondTask?.value

        XCTAssertEqual(probeCount.withLock { $0 }, 1)
        XCTAssertTrue(defaults.bool(forKey: VPNManager.wirelessProbeCompletedDefaultsKey))
    }
}
