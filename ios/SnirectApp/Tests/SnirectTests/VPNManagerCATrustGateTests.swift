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

@MainActor
final class VPNManagerCATrustGateTests: XCTestCase {
    func testSetVPNEnabledBlocksWhenUntrusted() async {
        let evalCount = LockedBox(0)
        var startCount = 0

        let manager = VPNManager(
            initialCATrustStatus: .untrusted,
            caTrustEvaluator: {
                evalCount.withLock { $0 += 1 }
                return .untrusted
            },
            tunnelStartHandler: { _, _ in
                startCount += 1
            },
            autoInitialize: false
        )

        await manager.performSetVPNEnabled(true)

        XCTAssertEqual(startCount, 0)
        XCTAssertEqual(evalCount.withLock { $0 }, 1)
        XCTAssertEqual(manager.caTrustStatus, .untrusted)
        XCTAssertTrue(manager.isShowingCATrustGuard)
    }

    func testSetVPNEnabledBlocksWhenNotGenerated() async {
        let evalCount = LockedBox(0)
        var startCount = 0

        let manager = VPNManager(
            initialCATrustStatus: .notGenerated,
            caTrustEvaluator: {
                evalCount.withLock { $0 += 1 }
                return .notGenerated
            },
            tunnelStartHandler: { _, _ in
                startCount += 1
            },
            autoInitialize: false
        )

        await manager.performSetVPNEnabled(true)

        XCTAssertEqual(startCount, 0)
        XCTAssertEqual(evalCount.withLock { $0 }, 1)
        XCTAssertEqual(manager.caTrustStatus, .notGenerated)
        XCTAssertTrue(manager.isShowingCATrustGuard)
    }

    func testSetVPNEnabledRefreshesStaleStatusAndProceedsWhenTrusted() async {
        let evalCount = LockedBox(0)
        var startCount = 0

        let manager = VPNManager(
            initialCATrustStatus: .untrusted,
            caTrustEvaluator: {
                evalCount.withLock { $0 += 1 }
                return .trusted
            },
            tunnelStartHandler: { _, isReconnect in
                XCTAssertFalse(isReconnect)
                startCount += 1
            },
            autoInitialize: false
        )

        await manager.performSetVPNEnabled(true)

        XCTAssertEqual(evalCount.withLock { $0 }, 1)
        XCTAssertEqual(startCount, 1)
        XCTAssertEqual(manager.caTrustStatus, .trusted)
        XCTAssertFalse(manager.isShowingCATrustGuard)
    }

    func testSetVPNEnabledProceedsWithoutRecheckWhenCachedTrusted() async {
        let evalCount = LockedBox(0)
        var startCount = 0

        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            caTrustEvaluator: {
                evalCount.withLock { $0 += 1 }
                return .untrusted
            },
            tunnelStartHandler: { _, _ in
                startCount += 1
            },
            autoInitialize: false
        )

        await manager.performSetVPNEnabled(true)

        XCTAssertEqual(evalCount.withLock { $0 }, 0)
        XCTAssertEqual(startCount, 1)
        XCTAssertFalse(manager.isShowingCATrustGuard)
    }

    func testSetVPNEnabledProceedsWhenBypassCATrustCheckIsTrue() async {
        let evalCount = LockedBox(0)
        var startCount = 0

        let manager = VPNManager(
            initialCATrustStatus: .untrusted,
            caTrustEvaluator: {
                evalCount.withLock { $0 += 1 }
                return .untrusted
            },
            tunnelStartHandler: { _, _ in
                startCount += 1
            },
            autoInitialize: false
        )

        await manager.performSetVPNEnabled(true, bypassCATrustCheck: true)

        XCTAssertEqual(evalCount.withLock { $0 }, 0)
        XCTAssertEqual(startCount, 1)
        XCTAssertFalse(manager.isShowingCATrustGuard)
        XCTAssertEqual(manager.caTrustStatus, .untrusted)
        XCTAssertTrue(manager.caTrustStatus.needsSetup)
    }

    func testSetVPNEnabledProceedsWhenBypassedAndNotGenerated() async {
        var startCount = 0

        let manager = VPNManager(
            initialCATrustStatus: .notGenerated,
            caTrustEvaluator: { .notGenerated },
            tunnelStartHandler: { _, _ in
                startCount += 1
            },
            autoInitialize: false
        )

        await manager.performSetVPNEnabled(true, bypassCATrustCheck: true)

        XCTAssertEqual(startCount, 1)
        XCTAssertFalse(manager.isShowingCATrustGuard)
        XCTAssertEqual(manager.caTrustStatus, .notGenerated)
        XCTAssertTrue(manager.caTrustStatus.needsSetup)
    }

    func testReconnectBlocksWhenUntrustedAndProceedsWhenBypassed() async {
        let evalCount = LockedBox(0)
        var startCount = 0
        var lastWasReconnect = false

        let manager = VPNManager(
            initialCATrustStatus: .untrusted,
            caTrustEvaluator: {
                evalCount.withLock { $0 += 1 }
                return .untrusted
            },
            tunnelStartHandler: { _, isReconnect in
                startCount += 1
                lastWasReconnect = isReconnect
            },
            autoInitialize: false
        )

        await manager.performReconnect()
        XCTAssertEqual(startCount, 0)
        XCTAssertEqual(evalCount.withLock { $0 }, 1)
        XCTAssertTrue(manager.isShowingCATrustGuard)

        await manager.performReconnect(bypassCATrustCheck: true)
        XCTAssertEqual(startCount, 1)
        XCTAssertTrue(lastWasReconnect)
        XCTAssertFalse(manager.isShowingCATrustGuard)
        XCTAssertTrue(manager.caTrustStatus.needsSetup)
    }

    func testReconnectProceedsWhenTrusted() async {
        var startCount = 0
        var lastWasReconnect = false

        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            caTrustEvaluator: { .trusted },
            tunnelStartHandler: { _, isReconnect in
                startCount += 1
                lastWasReconnect = isReconnect
            },
            autoInitialize: false
        )

        await manager.performReconnect()

        XCTAssertEqual(startCount, 1)
        XCTAssertTrue(lastWasReconnect)
        XCTAssertFalse(manager.isShowingCATrustGuard)
    }

    func testDisconnectIsNeverBlockedWhenUntrusted() async {
        let evalCount = LockedBox(0)
        var stopCount = 0

        let manager = VPNManager(
            initialCATrustStatus: .untrusted,
            caTrustEvaluator: {
                evalCount.withLock { $0 += 1 }
                return .untrusted
            },
            tunnelStopHandler: {
                stopCount += 1
            },
            autoInitialize: false
        )

        await manager.performSetVPNEnabled(false)

        XCTAssertEqual(stopCount, 1)
        XCTAssertEqual(evalCount.withLock { $0 }, 0)
        XCTAssertFalse(manager.isShowingCATrustGuard)
    }

    func testTroubleshootingFAQHasFourItems() {
        XCTAssertEqual(CATroubleshootingFAQItem.all.count, 4)
        for item in CATroubleshootingFAQItem.all {
            XCTAssertFalse(item.question.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            XCTAssertFalse(item.answer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
    }
}
