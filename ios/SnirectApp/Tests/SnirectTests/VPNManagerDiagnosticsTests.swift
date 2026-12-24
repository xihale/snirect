import Foundation
import NetworkExtension
import SnirectCore
import XCTest
@testable import Snirect

@MainActor
final class VPNManagerDiagnosticsTests: XCTestCase {
    func testCollectDiagnosticSnapshotWhenConnectedUsesLiveIPCStatusAndLogs() async {
        var sentCommands: [String] = []
        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .connected,
            initialSettings: SnirectSettings(),
            providerMessageSender: { command in
                sentCommands.append(command)
                switch command {
                case "status":
                    let status = ProxyStatus(running: true, port: 44300, addr: "127.0.0.1:44300")
                    return try? JSONEncoder().encode(status)
                case "logs":
                    return Data("[INFO] live line 1\n[INFO] live line 2\n".utf8)
                default:
                    return nil
                }
            },
            fallbackLogReader: { _ in
                "[INFO] fallback should not be used"
            }
        )

        let snapshot = await manager.collectDiagnosticSnapshot()
        XCTAssertEqual(snapshot.serviceStatus, "running")
        XCTAssertEqual(snapshot.recentLogs, ["[INFO] live line 1", "[INFO] live line 2"])
        XCTAssertEqual(Set(sentCommands), Set(["status", "logs"]))
    }

    func testCollectDiagnosticSnapshotWhenConnectedAndDegradedReportsDegradedAndFallsBackToFileLogs() async {
        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .connected,
            initialSettings: SnirectSettings(),
            providerMessageSender: { command in
                switch command {
                case "status":
                    let status = ProxyStatus(running: false, port: 0, addr: "", lastError: "listener closed")
                    return try? JSONEncoder().encode(status)
                case "logs":
                    return Data()
                default:
                    return nil
                }
            },
            fallbackLogReader: { maxLines in
                XCTAssertEqual(maxLines, 100)
                return "[ERROR] fallback tunnel log\n"
            }
        )

        let snapshot = await manager.collectDiagnosticSnapshot()
        XCTAssertEqual(snapshot.serviceStatus, "degraded")
        XCTAssertEqual(snapshot.recentLogs, ["[ERROR] fallback tunnel log"])
    }

    func testCollectDiagnosticSnapshotWhenDisconnectedReportsStoppedAndReadsFallbackFile() async {
        var ipcCalled = false
        let lines = (1...120).map { "[INFO] line-\($0)" }.joined(separator: "\n")
        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .disconnected,
            initialSettings: SnirectSettings(),
            providerMessageSender: { _ in
                ipcCalled = true
                return nil
            },
            fallbackLogReader: { maxLines in
                XCTAssertEqual(maxLines, 100)
                return lines
            }
        )

        let snapshot = await manager.collectDiagnosticSnapshot()
        XCTAssertFalse(ipcCalled)
        XCTAssertEqual(snapshot.serviceStatus, "stopped")
        XCTAssertEqual(snapshot.recentLogs.count, 100)
        XCTAssertEqual(snapshot.recentLogs.first, "[INFO] line-21")
        XCTAssertEqual(snapshot.recentLogs.last, "[INFO] line-120")
    }

    func testCollectDiagnosticSnapshotBoundsStalledIPCAndFallsBackToFileLogs() async {
        var stalledIPCCompleted = false
        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .connected,
            initialSettings: SnirectSettings(),
            providerMessageSender: { _ in
                do {
                    try await Task.sleep(for: .seconds(5))
                    stalledIPCCompleted = true
                } catch {
                    // Cancelled by the IPC timeout under test.
                }
                return nil
            },
            fallbackLogReader: { _ in
                "[WARN] recovered after IPC timeout"
            }
        )

        let snapshot = await manager.collectDiagnosticSnapshot(ipcTimeoutSeconds: 0.15)

        // The snapshot must return while the stalled IPC is still sleeping (never awaited
        // to completion) rather than waiting out its 5 seconds.
        XCTAssertFalse(stalledIPCCompleted)
        XCTAssertEqual(snapshot.serviceStatus, "running")
        XCTAssertEqual(snapshot.recentLogs, ["[WARN] recovered after IPC timeout"])
    }
}
