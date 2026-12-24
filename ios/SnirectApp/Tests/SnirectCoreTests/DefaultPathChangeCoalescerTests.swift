import Foundation
import SnirectCore
import XCTest

final class DefaultPathChangeCoalescerTests: XCTestCase {
    func testUnsatisfiedAndNilTransitionsAreIgnoredWhenIdle() {
        var coalescer = DefaultPathChangeCoalescer<String>(
            debounceInterval: 0.75,
            wakeCooldownInterval: 2.5
        )
        coalescer.seedInitialPath("wifi-home", isSatisfied: true)

        XCTAssertEqual(
            coalescer.handlePathUpdate("wifi-home", isSatisfied: false, now: 10.0),
            .ignore
        )
        XCTAssertEqual(
            coalescer.handlePathUpdate(nil, isSatisfied: false, now: 10.2),
            .ignore
        )
        XCTAssertFalse(coalescer.hasPendingReset)
        XCTAssertEqual(coalescer.lastAppliedPath, "wifi-home")
    }

    func testUnsatisfiedTransitionCancelsPendingReset() {
        var coalescer = DefaultPathChangeCoalescer<String>(
            debounceInterval: 0.75,
            wakeCooldownInterval: 2.5
        )
        coalescer.seedInitialPath("wifi-home", isSatisfied: true)

        let scheduled = coalescer.handlePathUpdate("cellular", isSatisfied: true, now: 10.0)
        guard case let .scheduleReset(delay, generation) = scheduled else {
            return XCTFail("Expected scheduleReset, got \(scheduled)")
        }
        XCTAssertEqual(delay, 0.75)
        XCTAssertTrue(coalescer.hasPendingReset)

        XCTAssertEqual(
            coalescer.handlePathUpdate("cellular", isSatisfied: false, now: 10.2),
            .cancelPending
        )
        XCTAssertFalse(coalescer.hasPendingReset)
        XCTAssertFalse(coalescer.confirmPendingReset(generation: generation, now: 10.75))
        XCTAssertEqual(coalescer.lastAppliedPath, "wifi-home")
    }

    func testBriefOfflineRoundTripToSamePathDoesNotReset() {
        var coalescer = DefaultPathChangeCoalescer<String>(
            debounceInterval: 0.75,
            wakeCooldownInterval: 2.5
        )
        coalescer.seedInitialPath("wifi-home", isSatisfied: true)

        XCTAssertEqual(
            coalescer.handlePathUpdate(nil, isSatisfied: false, now: 20.0),
            .ignore
        )
        XCTAssertEqual(
            coalescer.handlePathUpdate("wifi-home", isSatisfied: false, now: 20.3),
            .ignore
        )
        XCTAssertEqual(
            coalescer.handlePathUpdate("wifi-home", isSatisfied: true, now: 21.0),
            .ignore
        )
        XCTAssertFalse(coalescer.hasPendingReset)
        XCTAssertEqual(coalescer.lastAppliedPath, "wifi-home")
    }

    func testOfflineTransitionToDifferentPathSchedulesAndConfirmsReset() {
        var coalescer = DefaultPathChangeCoalescer<String>(
            debounceInterval: 0.75,
            wakeCooldownInterval: 2.5
        )
        coalescer.seedInitialPath("wifi-home", isSatisfied: true)

        XCTAssertEqual(
            coalescer.handlePathUpdate(nil, isSatisfied: false, now: 20.0),
            .ignore
        )

        let decision = coalescer.handlePathUpdate("cellular", isSatisfied: true, now: 20.5)
        guard case let .scheduleReset(delay, generation) = decision else {
            return XCTFail("Expected scheduleReset, got \(decision)")
        }
        XCTAssertEqual(delay, 0.75)
        XCTAssertTrue(coalescer.confirmPendingReset(generation: generation, now: 21.25))
        XCTAssertEqual(coalescer.lastAppliedPath, "cellular")
        XCTAssertFalse(coalescer.hasPendingReset)

        // Subsequent duplicate notification on the newly applied path is ignored.
        XCTAssertEqual(
            coalescer.handlePathUpdate("cellular", isSatisfied: true, now: 22.0),
            .ignore
        )
    }

    func testRapidHandoffFlapsOnlyApplyFinalStablePath() {
        var coalescer = DefaultPathChangeCoalescer<String>(
            debounceInterval: 0.75,
            wakeCooldownInterval: 2.5
        )
        coalescer.seedInitialPath("wifi-home", isSatisfied: true)

        let first = coalescer.handlePathUpdate("cellular-lte", isSatisfied: true, now: 30.0)
        guard case let .scheduleReset(_, gen1) = first else {
            return XCTFail("Expected scheduleReset for cellular-lte")
        }

        // Duplicate delivery of the already-pending path keeps existing timer.
        XCTAssertEqual(
            coalescer.handlePathUpdate("cellular-lte", isSatisfied: true, now: 30.1),
            .ignore
        )

        let second = coalescer.handlePathUpdate("cellular-5g", isSatisfied: true, now: 30.3)
        guard case let .scheduleReset(_, gen2) = second else {
            return XCTFail("Expected scheduleReset for cellular-5g")
        }
        XCTAssertNotEqual(gen1, gen2)

        // Stale generation from first timer cannot confirm.
        XCTAssertFalse(coalescer.confirmPendingReset(generation: gen1, now: 30.75))
        XCTAssertEqual(coalescer.lastAppliedPath, "wifi-home")

        // Final generation confirms and updates baseline.
        XCTAssertTrue(coalescer.confirmPendingReset(generation: gen2, now: 31.05))
        XCTAssertEqual(coalescer.lastAppliedPath, "cellular-5g")
    }

    func testFlappingBackToBaselineCancelsPendingReset() {
        var coalescer = DefaultPathChangeCoalescer<String>(
            debounceInterval: 0.75,
            wakeCooldownInterval: 2.5
        )
        coalescer.seedInitialPath("wifi-home", isSatisfied: true)

        let scheduled = coalescer.handlePathUpdate("cellular", isSatisfied: true, now: 40.0)
        guard case let .scheduleReset(_, generation) = scheduled else {
            return XCTFail("Expected scheduleReset")
        }

        XCTAssertEqual(
            coalescer.handlePathUpdate("wifi-home", isSatisfied: true, now: 40.3),
            .cancelPending
        )
        XCTAssertFalse(coalescer.hasPendingReset)
        XCTAssertFalse(coalescer.confirmPendingReset(generation: generation, now: 40.75))
        XCTAssertEqual(coalescer.lastAppliedPath, "wifi-home")
    }

    func testPostWakeDeduplicationSuppressesFlushAndUpdatesBaseline() {
        var coalescer = DefaultPathChangeCoalescer<String>(
            debounceInterval: 0.75,
            wakeCooldownInterval: 2.5
        )
        coalescer.seedInitialPath("wifi-home", isSatisfied: true)

        // Pending reset before wake is cancelled when wake() runs.
        let preWake = coalescer.handlePathUpdate("cellular", isSatisfied: true, now: 99.8)
        guard case let .scheduleReset(_, preWakeGen) = preWake else {
            return XCTFail("Expected scheduleReset")
        }
        XCTAssertEqual(coalescer.recordWake(now: 100.0), .cancelPending)
        XCTAssertFalse(coalescer.confirmPendingReset(generation: preWakeGen, now: 100.6))

        // Post-wake callback on a new network during cooldown updates baseline without flushing.
        XCTAssertEqual(
            coalescer.handlePathUpdate("wifi-office", isSatisfied: true, now: 101.2),
            .ignore
        )
        XCTAssertEqual(coalescer.lastAppliedPath, "wifi-office")
        XCTAssertFalse(coalescer.hasPendingReset)

        // After cooldown expires, same path as updated baseline does not flush.
        XCTAssertEqual(
            coalescer.handlePathUpdate("wifi-office", isSatisfied: true, now: 103.0),
            .ignore
        )

        // Switching to another network after cooldown triggers normal debounced reset.
        let postCooldown = coalescer.handlePathUpdate("cellular", isSatisfied: true, now: 103.5)
        guard case let .scheduleReset(delay, postGen) = postCooldown else {
            return XCTFail("Expected scheduleReset after wake cooldown, got \(postCooldown)")
        }
        XCTAssertEqual(delay, 0.75)
        XCTAssertTrue(coalescer.confirmPendingReset(generation: postGen, now: 104.25))
        XCTAssertEqual(coalescer.lastAppliedPath, "cellular")
    }

    func testRecordWakeSeedsSatisfiedCurrentPathImmediately() {
        var coalescer = DefaultPathChangeCoalescer<String>(
            debounceInterval: 0.75,
            wakeCooldownInterval: 2.5
        )
        coalescer.seedInitialPath("wifi-home", isSatisfied: true)

        XCTAssertEqual(
            coalescer.recordWake(now: 100.0, currentPath: "wifi-office", isSatisfied: true),
            .ignore
        )
        XCTAssertEqual(coalescer.lastAppliedPath, "wifi-office")

        // Even after cooldown expires, wifi-office matches baseline so no redundant flush occurs.
        XCTAssertEqual(
            coalescer.handlePathUpdate("wifi-office", isSatisfied: true, now: 105.0),
            .ignore
        )
    }

    func testSleepAndStopCancellationInvalidatePendingResets() {
        var coalescer = DefaultPathChangeCoalescer<String>(
            debounceInterval: 0.75,
            wakeCooldownInterval: 2.5
        )
        coalescer.seedInitialPath("wifi-home", isSatisfied: true)

        // Sleep cancels pending reset and preserves baseline.
        let beforeSleep = coalescer.handlePathUpdate("cellular", isSatisfied: true, now: 50.0)
        guard case let .scheduleReset(_, sleepGen) = beforeSleep else {
            return XCTFail("Expected scheduleReset")
        }
        XCTAssertEqual(coalescer.recordSleep(), .cancelPending)
        XCTAssertFalse(coalescer.hasPendingReset)
        XCTAssertFalse(coalescer.confirmPendingReset(generation: sleepGen, now: 50.75))
        XCTAssertEqual(coalescer.lastAppliedPath, "wifi-home")

        // Stop/reset clears pending reset and baseline.
        let beforeStop = coalescer.handlePathUpdate("cellular", isSatisfied: true, now: 60.0)
        guard case let .scheduleReset(_, stopGen) = beforeStop else {
            return XCTFail("Expected scheduleReset")
        }
        coalescer.reset()
        XCTAssertFalse(coalescer.hasPendingReset)
        XCTAssertNil(coalescer.lastAppliedPath)
        XCTAssertFalse(coalescer.confirmPendingReset(generation: stopGen, now: 60.75))
    }

    func testInitialUnsatisfiedSeedAllowsFirstSatisfiedPathToReset() {
        var coalescer = DefaultPathChangeCoalescer<String>(
            debounceInterval: 0.75,
            wakeCooldownInterval: 2.5
        )
        coalescer.seedInitialPath(nil, isSatisfied: false)
        XCTAssertNil(coalescer.lastAppliedPath)

        let decision = coalescer.handlePathUpdate("wifi-home", isSatisfied: true, now: 5.0)
        guard case let .scheduleReset(_, generation) = decision else {
            return XCTFail("Expected scheduleReset when coming online from nil baseline")
        }
        XCTAssertTrue(coalescer.confirmPendingReset(generation: generation, now: 5.75))
        XCTAssertEqual(coalescer.lastAppliedPath, "wifi-home")
    }

    func testCustomEqualityComparatorIsUsed() {
        struct MockPath {
            let interface: String
            let sequenceNumber: Int
        }

        var coalescer = DefaultPathChangeCoalescer<MockPath>(
            debounceInterval: 0.5,
            wakeCooldownInterval: 2.0,
            areEqual: { $0.interface == $1.interface }
        )
        coalescer.seedInitialPath(MockPath(interface: "en0", sequenceNumber: 1), isSatisfied: true)

        // Different sequenceNumber but equal interface per custom comparator -> ignored.
        XCTAssertEqual(
            coalescer.handlePathUpdate(MockPath(interface: "en0", sequenceNumber: 2), isSatisfied: true, now: 10.0),
            .ignore
        )

        // Different interface -> schedules reset.
        let decision = coalescer.handlePathUpdate(
            MockPath(interface: "pdp_ip0", sequenceNumber: 3),
            isSatisfied: true,
            now: 11.0
        )
        guard case let .scheduleReset(delay, generation) = decision else {
            return XCTFail("Expected scheduleReset")
        }
        XCTAssertEqual(delay, 0.5)
        XCTAssertTrue(coalescer.confirmPendingReset(generation: generation, now: 11.5))
        XCTAssertEqual(coalescer.lastAppliedPath?.interface, "pdp_ip0")
    }
}
