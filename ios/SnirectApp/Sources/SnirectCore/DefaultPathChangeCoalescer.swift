import Foundation

/// Action returned by `DefaultPathChangeCoalescer` for a lifecycle or path update event.
public enum DefaultPathChangeDecision: Equatable, Sendable {
    /// Do nothing; no pending reset needs to be cancelled or scheduled.
    case ignore
    /// Cancel any previously scheduled debounced reset without scheduling a new one.
    case cancelPending
    /// Cancel any previously scheduled debounced reset and schedule a new one after `delay` seconds.
    /// Pass `generation` back to `confirmPendingReset(generation:now:)` when the timer fires.
    case scheduleReset(delay: TimeInterval, generation: UInt64)
}

/// Pure state machine that filters, debounces, and wake-deduplicates `NEProvider.defaultPath`
/// updates before triggering `SnirectCoreBridge.onNetworkChange()`.
///
/// Designed to be serialized on a dedicated `DispatchQueue` in `PacketTunnelProvider` and tested
/// directly in `SnirectCoreTests` without instantiating `NEPacketTunnelProvider`.
public struct DefaultPathChangeCoalescer<Path> {
    public static var defaultDebounceInterval: TimeInterval { 0.75 }
    public static var defaultWakeCooldownInterval: TimeInterval { 2.5 }

    public let debounceInterval: TimeInterval
    public let wakeCooldownInterval: TimeInterval

    private let areEqual: (Path, Path) -> Bool
    public private(set) var lastAppliedPath: Path?
    private var pendingPath: Path?
    private var pendingGeneration: UInt64 = 0
    private var lastWakeTimestamp: TimeInterval?

    public var hasPendingReset: Bool {
        pendingPath != nil
    }

    public init(
        debounceInterval: TimeInterval = DefaultPathChangeCoalescer.defaultDebounceInterval,
        wakeCooldownInterval: TimeInterval = DefaultPathChangeCoalescer.defaultWakeCooldownInterval,
        areEqual: @escaping (Path, Path) -> Bool
    ) {
        self.debounceInterval = max(0, debounceInterval)
        self.wakeCooldownInterval = max(0, wakeCooldownInterval)
        self.areEqual = areEqual
    }

    /// Seeds the initial baseline path when observation starts.
    /// Only `.satisfied` paths establish a baseline; `nil` or non-satisfied paths leave the baseline unset.
    public mutating func seedInitialPath(_ path: Path?, isSatisfied: Bool) {
        clearPendingState()
        if let path, isSatisfied {
            lastAppliedPath = path
        } else {
            lastAppliedPath = nil
        }
    }

    /// Evaluates a `defaultPath` change at monotonic timestamp `now` (in seconds).
    public mutating func handlePathUpdate(
        _ path: Path?,
        isSatisfied: Bool,
        now: TimeInterval
    ) -> DefaultPathChangeDecision {
        // Ignore nil and non-satisfied transitions (e.g. .unsatisfied/.invalid/.satisfiable),
        // keeping the last applied baseline intact for brief offline round-trips while cancelling
        // any in-flight debounce timer.
        guard let path, isSatisfied else {
            return cancelPending()
        }

        // During the post-wake cooldown window, `wake()` has already flushed DNS and drained pools.
        // Update the baseline to the new satisfied path without triggering a duplicate reset.
        if isWithinWakeCooldown(now: now) {
            lastAppliedPath = path
            return cancelPending()
        }

        // Returning to or remaining on the last applied path requires no reset.
        if let lastAppliedPath, areEqual(path, lastAppliedPath) {
            return cancelPending()
        }

        // Duplicate delivery of the already-pending path keeps the existing debounce timer intact.
        if let pendingPath, areEqual(path, pendingPath) {
            return .ignore
        }

        pendingPath = path
        pendingGeneration &+= 1
        return .scheduleReset(delay: debounceInterval, generation: pendingGeneration)
    }

    /// Confirms a debounced reset when its scheduled timer fires.
    /// Returns `true` if `onNetworkChange()` should be invoked, and updates `lastAppliedPath`.
    public mutating func confirmPendingReset(generation: UInt64, now: TimeInterval) -> Bool {
        guard generation == pendingGeneration, let path = pendingPath else {
            return false
        }

        pendingPath = nil

        if isWithinWakeCooldown(now: now) {
            lastAppliedPath = path
            return false
        }

        if let lastAppliedPath, areEqual(path, lastAppliedPath) {
            return false
        }

        lastAppliedPath = path
        return true
    }

    /// Records a tunnel `wake()` event at monotonic timestamp `now` (in seconds) and cancels any
    /// pending debounced reset. If `currentPath` is already satisfied at wake time, it is recorded
    /// as the new baseline.
    @discardableResult
    public mutating func recordWake(
        now: TimeInterval,
        currentPath: Path? = nil,
        isSatisfied: Bool = false
    ) -> DefaultPathChangeDecision {
        lastWakeTimestamp = now
        if let currentPath, isSatisfied {
            lastAppliedPath = currentPath
        }
        return cancelPending()
    }

    /// Records a tunnel `sleep()` event and cancels any pending debounced reset while preserving
    /// the last applied path baseline (since `OnSleep` preserves the DNS cache).
    @discardableResult
    public mutating func recordSleep() -> DefaultPathChangeDecision {
        cancelPending()
    }

    /// Cancels any pending debounced reset and invalidates its generation token.
    @discardableResult
    public mutating func cancelPending() -> DefaultPathChangeDecision {
        let hadPending = pendingPath != nil
        clearPendingState()
        return hadPending ? .cancelPending : .ignore
    }

    /// Resets all tracked path, wake, and pending timer state (e.g. when stopping observation).
    public mutating func reset() {
        lastAppliedPath = nil
        lastWakeTimestamp = nil
        clearPendingState()
    }

    private func isWithinWakeCooldown(now: TimeInterval) -> Bool {
        guard let lastWakeTimestamp, now >= lastWakeTimestamp else {
            return false
        }
        return (now - lastWakeTimestamp) < wakeCooldownInterval
    }

    private mutating func clearPendingState() {
        pendingPath = nil
        pendingGeneration &+= 1
    }
}

public extension DefaultPathChangeCoalescer where Path: Equatable {
    init(
        debounceInterval: TimeInterval = DefaultPathChangeCoalescer.defaultDebounceInterval,
        wakeCooldownInterval: TimeInterval = DefaultPathChangeCoalescer.defaultWakeCooldownInterval
    ) {
        self.init(
            debounceInterval: debounceInterval,
            wakeCooldownInterval: wakeCooldownInterval,
            areEqual: ==
        )
    }
}
