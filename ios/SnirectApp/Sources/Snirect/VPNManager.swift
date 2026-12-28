import CoreTelephony
import Foundation
import NetworkExtension
import SnirectCore
import UIKit
import os

struct DiagnosticSnapshot: Equatable, Sendable {
    let serviceStatus: String
    let recentLogs: [String]
}

struct CustomRulesSnapshot: Equatable, Sendable {
    struct SNIEntry: Equatable, Sendable {
        let pattern: String
        let sni: String
    }

    struct HostEntry: Equatable, Sendable {
        let pattern: String
        let target: String
    }

    let overlay: CustomRulesOverlay
    let sortedSNIEntries: [SNIEntry]
    let sortedHostEntries: [HostEntry]
    let totalCount: Int

    init(
        overlay: CustomRulesOverlay,
        sortedSNIEntries: [SNIEntry],
        sortedHostEntries: [HostEntry],
        totalCount: Int
    ) {
        self.overlay = overlay
        self.sortedSNIEntries = sortedSNIEntries
        self.sortedHostEntries = sortedHostEntries
        self.totalCount = totalCount
    }

    init(overlay: CustomRulesOverlay, excludeDomainsCount: Int) {
        self.overlay = overlay
        self.sortedSNIEntries = overlay.alterHostname.keys.sorted().map { pattern in
            SNIEntry(pattern: pattern, sni: overlay.alterHostname[pattern] ?? "")
        }
        self.sortedHostEntries = overlay.hosts.keys.sorted().map { pattern in
            HostEntry(pattern: pattern, target: overlay.hosts[pattern] ?? "")
        }
        self.totalCount = overlay.alterHostname.count + overlay.hosts.count + excludeDomainsCount
    }
}

struct TunnelHealthIssue: Equatable {
    let title: String
    let detail: String
    let isDegraded: Bool
}

@MainActor
protocol TunnelManagerControlling: AnyObject {
    var isOnDemandEnabled: Bool { get set }
    var onDemandRules: [NEOnDemandRule]? { get set }
    var connectionStatus: NEVPNStatus { get }
    func savePreferences() async throws
    func loadPreferences() async throws
    func startTunnel(options: [String: NSObject]?) throws
    func stopTunnel()
}

@MainActor
private final class SystemTunnelManagerController: TunnelManagerControlling {
    let manager: NETunnelProviderManager

    init(_ manager: NETunnelProviderManager) {
        self.manager = manager
    }

    var isOnDemandEnabled: Bool {
        get { manager.isOnDemandEnabled }
        set { manager.isOnDemandEnabled = newValue }
    }

    var onDemandRules: [NEOnDemandRule]? {
        get { manager.onDemandRules }
        set { manager.onDemandRules = newValue }
    }

    var connectionStatus: NEVPNStatus {
        manager.connection.status
    }

    func savePreferences() async throws {
        try await manager.saveToPreferences()
    }

    func loadPreferences() async throws {
        try await manager.loadFromPreferences()
    }

    func startTunnel(options: [String: NSObject]?) throws {
        try manager.connection.startVPNTunnel(options: options)
    }

    func stopTunnel() {
        manager.connection.stopVPNTunnel()
    }
}

protocol CellularDataStateProviding: AnyObject {
    var restrictedState: CTCellularDataRestrictedState { get }
    var onRestrictedStateDidUpdate: ((CTCellularDataRestrictedState) -> Void)? { get set }
}

private final class SystemCellularDataStateProvider: CellularDataStateProviding {
    private let cellularData: CTCellularData

    init(cellularData: CTCellularData = CTCellularData()) {
        self.cellularData = cellularData
    }

    var restrictedState: CTCellularDataRestrictedState {
        cellularData.restrictedState
    }

    var onRestrictedStateDidUpdate: ((CTCellularDataRestrictedState) -> Void)? {
        get { cellularData.cellularDataRestrictionDidUpdateNotifier }
        set { cellularData.cellularDataRestrictionDidUpdateNotifier = newValue }
    }

    deinit {
        cellularData.cellularDataRestrictionDidUpdateNotifier = nil
    }
}

enum RuleOperationOutcome: Equatable {
    case appliedLive(matchDomainsCount: Int?)
    case savedOffline
    case savedNeedsReconnect(String)
    case failed(String)
}

enum RuleSyncOutcome: Equatable {
    case syncedLive(RuleSyncMetadata, changed: Bool)
    case syncedOffline(RuleSyncMetadata, changed: Bool)
    case syncedNeedsReconnect(RuleSyncMetadata, detail: String)
    case failed(String)
}

enum VPNError: Equatable {
    case startFailed(String)
    case reconnectFailed(String)
    case certServerStartFailed
    case openSafariFailed(String)
    case caNotGenerated
    case loadConfigFailed(String)
    case raw(String)

    var supportsRetryConnect: Bool {
        switch self {
        case .startFailed, .reconnectFailed, .loadConfigFailed:
            return true
        case .certServerStartFailed, .openSafariFailed, .caNotGenerated, .raw:
            return false
        }
    }

    func localizedMessage(locale: Locale) -> String {
        switch self {
        case .startFailed(let detail):
            return L10n.format("vpn.error.startFailed", locale: locale, detail)
        case .reconnectFailed(let detail):
            return L10n.format("vpn.error.reconnectFailed", locale: locale, detail)
        case .certServerStartFailed:
            return L10n.string("vpn.error.certServerStartFailed", locale: locale)
        case .openSafariFailed(let url):
            return L10n.format("vpn.error.openSafariFailed", locale: locale, url)
        case .caNotGenerated:
            return L10n.string("vpn.error.caNotGenerated", locale: locale)
        case .loadConfigFailed(let detail):
            return L10n.format("vpn.error.loadConfigFailed", locale: locale, detail)
        case .raw(let message):
            return message
        }
    }
}

@MainActor
final class VPNManager: ObservableObject {
    @Published private(set) var vpnStatus: NEVPNStatus = .disconnected
    @Published private(set) var proxyStatus: ProxyStatus = ProxyStatus()
    @Published private(set) var hasReceivedProxyStatus: Bool = false
    @Published private(set) var lastDisconnectError: String?
    @Published private(set) var logEntries: [LogEntry] = []
    @Published private(set) var certServerURL: String?
    typealias CATrustEvaluator = @Sendable () -> CATrustStatus
    typealias TunnelStartHandler = @MainActor (_ settings: SnirectSettings, _ isReconnect: Bool) async throws -> Void
    typealias TunnelStopHandler = @MainActor () async throws -> Void
    typealias TunnelManagerProvider = @MainActor () async throws -> TunnelManagerControlling
    typealias ProviderMessageSender = @MainActor (_ command: String) async -> Data?
    typealias LocalClearLogsHandler = @Sendable () -> Void
    typealias LocalReloadRulesHandler = @Sendable (_ configJSON: String) -> RuleReloadResult
    typealias LocalSyncRulesHandler = @Sendable (_ urls: [String]) -> RuleSyncResult
    typealias LocalResetUpstreamRulesHandler = @Sendable () -> RuleReloadResult
    typealias FallbackLogReader = @Sendable (_ maxLines: Int) -> String
    typealias WirelessProbeExecutor = @Sendable (_ request: URLRequest) async throws -> Void
    typealias CustomRulesOverlayDecoder = @MainActor (_ rawJSON: String) -> CustomRulesOverlay

    @Published private(set) var caTrustStatus: CATrustStatus = .unknown
    @Published private(set) var isCheckingCATrust: Bool = false
    @Published private(set) var activeError: VPNError?
    @Published var isShowingCATrustGuard: Bool = false
    @Published private(set) var isBusy: Bool = false
    @Published private(set) var isRefreshing: Bool = false
    @Published private(set) var settings: SnirectSettings
    @Published private(set) var hasPendingConfigChanges: Bool = false
    @Published private(set) var ruleSyncMetadata: RuleSyncMetadata? = RuleSyncMetadata.load()
    @Published private(set) var isRuleOperationInProgress: Bool = false
    @Published private(set) var liveReloadNotice: String?

    private(set) var customRulesSnapshot: CustomRulesSnapshot

    private let caTrustEvaluator: CATrustEvaluator
    private let tunnelStartHandler: TunnelStartHandler?
    private let tunnelStopHandler: TunnelStopHandler?
    private let tunnelManagerProvider: TunnelManagerProvider?
    private var injectedTunnelManager: TunnelManagerControlling?
    private let providerMessageSender: ProviderMessageSender?
    private let localClearLogsHandler: LocalClearLogsHandler
    private let localReloadRulesHandler: LocalReloadRulesHandler
    private let localSyncRulesHandler: LocalSyncRulesHandler
    private let localResetUpstreamRulesHandler: LocalResetUpstreamRulesHandler
    private let fallbackLogReader: FallbackLogReader
    private let cellularDataStateProvider: CellularDataStateProviding
    private let wirelessProbeExecutor: WirelessProbeExecutor
    private let customRulesOverlayDecoder: CustomRulesOverlayDecoder
    private let settingsDefaults: UserDefaults?
    private var appliedSettings: SnirectSettings?
    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var pollTask: Task<Void, Never>?
    private var inFlightLogFetchTask: Task<Void, Never>?
    private var onDemandSyncTask: Task<Void, Never>?
    private var wirelessProbeTask: Task<Void, Never>?
    private var certServerExpiryTask: Task<Void, Never>?
    private var certBackgroundTaskID: UIBackgroundTaskIdentifier = .invalid
    private var isSceneActive: Bool = true
    private var isLogsVisible: Bool = false
    private var isUserInitiatedDisconnect: Bool = false
    private var isExpectingConnection: Bool = false
    private var userRefreshCount: Int = 0
    private var lastLogSeq: UInt64 = 0
    private var lastLogGeneration: UInt64 = 0
    private var hasLogCursor: Bool = false
    private var nextLogEntryID: Int = 0
    private var logFetchEpoch: UInt64 = 0

    private enum DecodedLogDeltaResult: Sendable {
        case stale
        case apply(delta: LogDelta, parsedEntries: [LogEntry])
    }

    private static let maxCachedLogEntries = 500
    private static let logPollIntervalSeconds: Double = 5.0
    private static let diagnosticMaxLogLines = 100
    static let diagnosticIPCTimeoutSeconds: TimeInterval = 3.0
    static let wirelessProbeCompletedDefaultsKey = "snirect.wirelessProbeCompleted.v1"

    static let fallbackShortVersion = "0.1.0"
    static let betaPrereleaseSuffix = "-beta.1"

    static var currentAppVersion: String {
        let raw = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let base = trimmed.isEmpty ? fallbackShortVersion : trimmed
        if base.contains("-") {
            return base
        }
        return "\(base)\(betaPrereleaseSuffix)"
    }

    static var displayVersion: String {
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "1"
        return "\(currentAppVersion) (\(build))"
    }

    init(
        initialCATrustStatus: CATrustStatus = .unknown,
        caTrustEvaluator: @escaping CATrustEvaluator = { CATrustChecker.checkCurrentRootCA() },
        tunnelStartHandler: TunnelStartHandler? = nil,
        tunnelStopHandler: TunnelStopHandler? = nil,
        autoInitialize: Bool = true,
        initialVPNStatus: NEVPNStatus = .disconnected,
        initialSettings: SnirectSettings? = nil,
        settingsDefaults: UserDefaults? = nil,
        providerMessageSender: ProviderMessageSender? = nil,
        localClearLogsHandler: @escaping LocalClearLogsHandler = {
            SnirectCoreBridge.configureSharedDataDir()
            SnirectCoreBridge.clearLogs()
        },
        localReloadRulesHandler: @escaping LocalReloadRulesHandler = { configJSON in
            SnirectCoreBridge.configureSharedDataDir()
            return SnirectCoreBridge.reloadRules(configJSON: configJSON)
        },
        localSyncRulesHandler: @escaping LocalSyncRulesHandler = { urls in
            SnirectCoreBridge.configureSharedDataDir()
            return SnirectCoreBridge.syncRules(urls: urls)
        },
        localResetUpstreamRulesHandler: @escaping LocalResetUpstreamRulesHandler = {
            SnirectCoreBridge.configureSharedDataDir()
            return SnirectCoreBridge.resetUpstreamRules()
        },
        fallbackLogReader: @escaping FallbackLogReader = { maxLines in
            SnirectCoreBridge.readFallbackTunnelLog(maxLines: maxLines)
        },
        tunnelManagerProvider: TunnelManagerProvider? = nil,
        existingTunnelManager: TunnelManagerControlling? = nil,
        cellularDataStateProvider: CellularDataStateProviding? = nil,
        wirelessProbeExecutor: @escaping WirelessProbeExecutor = { request in
            _ = try await URLSession.shared.data(for: request)
        },
        customRulesOverlayDecoder: @escaping CustomRulesOverlayDecoder = { rawJSON in
            CustomRulesCodec.decodeStoredOverlay(rawJSON)
        }
    ) {
        self.caTrustStatus = initialCATrustStatus
        self.caTrustEvaluator = caTrustEvaluator
        self.tunnelStartHandler = tunnelStartHandler
        self.tunnelStopHandler = tunnelStopHandler
        self.settingsDefaults = settingsDefaults
        self.tunnelManagerProvider = tunnelManagerProvider
        self.injectedTunnelManager = existingTunnelManager
        self.providerMessageSender = providerMessageSender
        self.localClearLogsHandler = localClearLogsHandler
        self.localReloadRulesHandler = localReloadRulesHandler
        self.localSyncRulesHandler = localSyncRulesHandler
        self.localResetUpstreamRulesHandler = localResetUpstreamRulesHandler
        self.fallbackLogReader = fallbackLogReader
        self.cellularDataStateProvider = cellularDataStateProvider ?? SystemCellularDataStateProvider()
        self.wirelessProbeExecutor = wirelessProbeExecutor
        self.customRulesOverlayDecoder = customRulesOverlayDecoder
        self.vpnStatus = initialVPNStatus
        let loadedSettings: SnirectSettings
        if let initialSettings {
            loadedSettings = initialSettings
        } else {
            loadedSettings = SnirectSettings.load(from: settingsDefaults)
        }
        self.settings = loadedSettings
        self.customRulesSnapshot = CustomRulesSnapshot(
            overlay: customRulesOverlayDecoder(loadedSettings.customRulesJSON),
            excludeDomainsCount: loadedSettings.excludeDomains.count
        )
        if let settingsDefaults {
            self.ruleSyncMetadata = RuleSyncMetadata.load(from: settingsDefaults)
        }
        if initialVPNStatus == .connected {
            self.appliedSettings = self.settings
        }

        self.cellularDataStateProvider.onRestrictedStateDidUpdate = { [weak self] state in
            Task { @MainActor [weak self] in
                self?.handleCellularDataRestrictionUpdate(state)
            }
        }

        guard autoInitialize else { return }

        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let connection = notification.object as? NEVPNConnection else { return }
            let newStatus = connection.status
            Task { @MainActor [weak self] in
                self?.handleStatusChange(newStatus, connection: connection)
            }
        }

        triggerWirelessDataPermissionAsync()
        Task {
            await refreshCATrustStatus()
        }

        Task {
            await loadManager()
            if isSceneActive {
                await refreshStatus(includeLogs: isLogsVisible)
            }
        }
    }

    deinit {
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
        cellularDataStateProvider.onRestrictedStateDidUpdate = nil
        pollTask?.cancel()
        inFlightLogFetchTask?.cancel()
        onDemandSyncTask?.cancel()
        wirelessProbeTask?.cancel()
        certServerExpiryTask?.cancel()
    }

    // MARK: - Derived State

    func errorMessage(locale: Locale) -> String? {
        activeError?.localizedMessage(locale: locale)
    }

    func statusLabel(locale: Locale) -> String {
        switch vpnStatus {
        case .connected:
            return L10n.string(isProxyDegraded ? "vpn.status.proxyError" : "vpn.status.connected", locale: locale)
        case .connecting, .reasserting:
            return L10n.string("vpn.status.connecting", locale: locale)
        case .disconnecting:
            return L10n.string("vpn.status.disconnecting", locale: locale)
        case .disconnected, .invalid:
            return L10n.string(lastDisconnectError != nil ? "vpn.status.failed" : "vpn.status.disconnected", locale: locale)
        @unknown default:
            return L10n.string("vpn.status.disconnected", locale: locale)
        }
    }

    var isConnected: Bool {
        vpnStatus == .connected
    }

    var isProxyDegraded: Bool {
        guard vpnStatus == .connected else { return false }
        if !proxyStatus.lastError.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return true
        }
        return hasReceivedProxyStatus && !proxyStatus.running
    }

    var isProxyHealthy: Bool {
        vpnStatus == .connected
            && proxyStatus.running
            && proxyStatus.lastError.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var hasTunnelError: Bool {
        !isConnectedOrTransitioning && lastDisconnectError != nil
    }

    func tunnelHealthIssue(locale: Locale) -> TunnelHealthIssue? {
        if isProxyDegraded {
            let detail = proxyStatus.lastError.trimmingCharacters(in: .whitespacesAndNewlines)
            return TunnelHealthIssue(
                title: L10n.string("vpn.health.proxyExited.title", locale: locale),
                detail: detail.isEmpty ? L10n.string("vpn.health.proxyExited.detail", locale: locale) : detail,
                isDegraded: true
            )
        }
        if let disconnectError = lastDisconnectError, !isConnectedOrTransitioning {
            return TunnelHealthIssue(
                title: L10n.string("vpn.health.tunnelFailed.title", locale: locale),
                detail: disconnectError,
                isDegraded: false
            )
        }
        return nil
    }

    var isTransitioning: Bool {
        vpnStatus == .connecting || vpnStatus == .reasserting || vpnStatus == .disconnecting
    }

    var isConnectedOrTransitioning: Bool {
        vpnStatus == .connected || vpnStatus == .connecting || vpnStatus == .reasserting
    }

    var localProxyAddress: String {
        if !proxyStatus.addr.isEmpty {
            return proxyStatus.addr
        }
        if proxyStatus.port > 0 {
            return "127.0.0.1:\(proxyStatus.port)"
        }
        return "127.0.0.1"
    }

    func uptimeText(at now: Date) -> String {
        let elapsed: Int64
        if let startedAt = proxyStatus.startedAt {
            elapsed = max(0, Int64(now.timeIntervalSince(startedAt)))
        } else {
            elapsed = max(0, proxyStatus.uptimeSec)
        }
        return Self.formatUptime(elapsed)
    }

    private static func formatUptime(_ seconds: Int64) -> String {
        let clamped = max(0, seconds)
        let hours = clamped / 3600
        let minutes = (clamped % 3600) / 60
        let secs = clamped % 60
        if hours > 0 {
            return String(format: "%d:%02d:%02d", hours, minutes, secs)
        }
        return String(format: "%02d:%02d", minutes, secs)
    }

    // MARK: - Settings

    func rulesSummary(locale: Locale = AppLanguagePreference.resolvedLocale) -> String {
        SnirectSettings.rulesSummary(customRulesCount: customRulesSnapshot.totalCount, locale: locale)
    }

    private func refreshCustomRulesSnapshot(for next: SnirectSettings, previous: SnirectSettings) {
        let jsonChanged = next.customRulesJSON != previous.customRulesJSON
        let excludesChanged = next.excludeDomains != previous.excludeDomains
        guard jsonChanged || excludesChanged else { return }

        if jsonChanged {
            let overlay = customRulesOverlayDecoder(next.customRulesJSON)
            customRulesSnapshot = CustomRulesSnapshot(
                overlay: overlay,
                excludeDomainsCount: next.excludeDomains.count
            )
        } else {
            customRulesSnapshot = CustomRulesSnapshot(
                overlay: customRulesSnapshot.overlay,
                sortedSNIEntries: customRulesSnapshot.sortedSNIEntries,
                sortedHostEntries: customRulesSnapshot.sortedHostEntries,
                totalCount: customRulesSnapshot.overlay.alterHostname.count
                    + customRulesSnapshot.overlay.hosts.count
                    + next.excludeDomains.count
            )
        }
    }

    func updateSettings(_ mutate: (inout SnirectSettings) -> Void) {
        let previous = settings
        var next = settings
        mutate(&next)
        guard next != previous else { return }
        refreshCustomRulesSnapshot(for: next, previous: previous)
        settings = next
        settings.save(to: settingsDefaults)
        if isConnected, let appliedSettings {
            hasPendingConfigChanges = appliedSettings.hasTunnelConfigChanges(comparedTo: settings)
        } else {
            hasPendingConfigChanges = false
        }
        if settings.hasOnDemandChanges(comparedTo: previous) {
            let toggledOn = !previous.onDemandEnabled && settings.onDemandEnabled
            let resumedFromEmptyAllowlist = isConnectedOrTransitioning
                && previous.isOnDemandPausedForMissingSSIDs
                && settings.onDemandEnabled
                && !settings.isOnDemandPausedForMissingSSIDs
            scheduleOnDemandSync(enableIfPreviouslySuspended: toggledOn || resumedFromEmptyAllowlist)
        }
    }

    /// Maps saved Connect On Demand settings to ordered `NEOnDemandRule` instances.
    static func makeOnDemandRules(for settings: SnirectSettings) -> [NEOnDemandRule] {
        OnDemandRules.makeRules(for: settings)
    }

    /// Syncs `isOnDemandEnabled` and `onDemandRules` to an existing `NETunnelProviderManager` profile
    /// without creating a new VPN profile before first-time connection or bypassing the Root CA trust guard.
    func syncOnDemandPreferences(enableIfPreviouslySuspended: Bool = false) async {
        let controller: TunnelManagerControlling?
        if let injectedTunnelManager {
            controller = injectedTunnelManager
        } else if let manager {
            controller = SystemTunnelManagerController(manager)
        } else {
            controller = nil
        }

        guard let controller else { return }

        let rules = Self.makeOnDemandRules(for: settings)

        let shouldEnable: Bool
        if !settings.onDemandEnabled || caTrustStatus != .trusted || rules.isEmpty {
            shouldEnable = false
        } else if enableIfPreviouslySuspended || controller.isOnDemandEnabled || isConnectedOrTransitioning {
            shouldEnable = true
        } else {
            // Preserve manual disconnect suspension until the user reconnects.
            shouldEnable = false
        }

        let rulesChanged = !OnDemandRules.rulesEqual(controller.onDemandRules, rules)
        let enabledChanged = controller.isOnDemandEnabled != shouldEnable
        guard rulesChanged || enabledChanged else { return }

        if rulesChanged {
            controller.onDemandRules = rules
        }
        if enabledChanged {
            controller.isOnDemandEnabled = shouldEnable
        }

        do {
            try await controller.savePreferences()
            try await controller.loadPreferences()
        } catch {
            activeError = .loadConfigFailed(error.localizedDescription)
        }
    }

    private func scheduleOnDemandSync(enableIfPreviouslySuspended: Bool) {
        onDemandSyncTask?.cancel()
        onDemandSyncTask = Task { [weak self] in
            guard let self else { return }
            await self.syncOnDemandPreferences(enableIfPreviouslySuspended: enableIfPreviouslySuspended)
        }
    }

    func waitForPendingOnDemandSync() async {
        await onDemandSyncTask?.value
    }

    func dismissLiveReloadNotice() {
        liveReloadNotice = nil
    }

    /// Saves rule settings to shared App Group storage and applies them live when connected
    /// (without setting `hasPendingConfigChanges` unless live tunnel refresh fails).
    @discardableResult
    func saveRuleSettingsAndReload(_ mutate: (inout SnirectSettings) -> Void) async -> RuleOperationOutcome {
        let previous = settings
        var next = settings
        mutate(&next)
        refreshCustomRulesSnapshot(for: next, previous: previous)
        settings = next
        settings.save(to: settingsDefaults)

        isRuleOperationInProgress = true
        defer { isRuleOperationInProgress = false }

        let reloadPayload = settings.ruleReloadConfigJSON()

        if isConnected {
            let command = "reloadRules:\(reloadPayload)"
            if let data = await sendTunnelCommand(command),
               let response = try? JSONDecoder().decode(TunnelRuleIPCResponse.self, from: data)
            {
                if response.ok && !response.requiresReconnect {
                    syncAppliedRuleFields()
                    if let appliedSettings {
                        hasPendingConfigChanges = appliedSettings.hasTunnelConfigChanges(comparedTo: settings)
                    } else {
                        hasPendingConfigChanges = false
                    }
                    liveReloadNotice = nil
                    return .appliedLive(matchDomainsCount: response.matchDomainsCount)
                }
                let detail = response.error?.trimmingCharacters(in: .whitespacesAndNewlines)
                let message = (detail?.isEmpty == false)
                    ? detail!
                    : L10n.string("rules.notice.reconnectRequired")
                hasPendingConfigChanges = true
                liveReloadNotice = message
                return .savedNeedsReconnect(message)
            }

            let fallbackMessage = L10n.string("rules.notice.tunnelUnavailable")
            hasPendingConfigChanges = true
            liveReloadNotice = fallbackMessage
            return .savedNeedsReconnect(fallbackMessage)
        }

        let localHandler = localReloadRulesHandler
        let localResult = await Task.detached(priority: .userInitiated) {
            localHandler(reloadPayload)
        }.value

        hasPendingConfigChanges = false
        liveReloadNotice = nil
        if !localResult.ok {
            let message = localResult.error ?? L10n.string("rules.error.reloadFailed")
            return .failed(message)
        }
        return .savedOffline
    }

    /// Syncs upstream rules via the active tunnel when connected, or locally against the shared
    /// App Group directory when disconnected.
    @discardableResult
    func syncUpstreamRules() async -> RuleSyncOutcome {
        guard !isRuleOperationInProgress else {
            return .failed(L10n.string("rules.error.busy"))
        }
        isRuleOperationInProgress = true
        defer { isRuleOperationInProgress = false }

        let urls = settings.ruleUpdateURLs
        let urlsJSON: String
        if urls.isEmpty {
            urlsJSON = ""
        } else if let encoded = try? JSONEncoder().encode(urls),
                  let str = String(data: encoded, encoding: .utf8)
        {
            urlsJSON = str
        } else {
            urlsJSON = ""
        }

        if isConnected {
            let command = urlsJSON.isEmpty ? "syncRules" : "syncRules:\(urlsJSON)"
            if let data = await sendTunnelCommand(command),
               let response = try? JSONDecoder().decode(TunnelRuleIPCResponse.self, from: data)
            {
                if response.ok || response.requiresReconnect {
                    let metadata = RuleSyncMetadata(
                        lastSyncedAt: Date(),
                        sourceURL: response.sourceURL ?? "",
                        hostsCount: response.hostsCount ?? 0,
                        alterCount: response.alterCount ?? 0
                    )
                    metadata.save(to: settingsDefaults)
                    ruleSyncMetadata = metadata

                    if response.requiresReconnect {
                        let detail = response.error?.trimmingCharacters(in: .whitespacesAndNewlines)
                        let message = (detail?.isEmpty == false)
                            ? detail!
                            : L10n.string("rules.notice.reconnectRequired")
                        hasPendingConfigChanges = true
                        liveReloadNotice = message
                        return .syncedNeedsReconnect(metadata, detail: message)
                    }
                    liveReloadNotice = nil
                    return .syncedLive(metadata, changed: response.changed ?? false)
                }
                let message = response.error ?? L10n.string("rules.error.syncFailed")
                return .failed(message)
            }

            // Fallback to local sync when tunnel IPC is unavailable.
            let localHandler = localSyncRulesHandler
            let localResult = await Task.detached(priority: .userInitiated) {
                localHandler(urls)
            }.value
            guard localResult.ok else {
                return .failed(localResult.error ?? L10n.string("rules.error.syncFailed"))
            }
            let metadata = RuleSyncMetadata(
                lastSyncedAt: Date(),
                sourceURL: localResult.sourceURL,
                hostsCount: localResult.hostsCount,
                alterCount: localResult.alterCount
            )
            metadata.save(to: settingsDefaults)
            ruleSyncMetadata = metadata
            let notice = L10n.string("rules.notice.tunnelUnavailable")
            hasPendingConfigChanges = true
            liveReloadNotice = notice
            return .syncedNeedsReconnect(metadata, detail: notice)
        }

        let localHandler = localSyncRulesHandler
        let localResult = await Task.detached(priority: .userInitiated) {
            localHandler(urls)
        }.value
        guard localResult.ok else {
            return .failed(localResult.error ?? L10n.string("rules.error.syncFailed"))
        }
        let metadata = RuleSyncMetadata(
            lastSyncedAt: Date(),
            sourceURL: localResult.sourceURL,
            hostsCount: localResult.hostsCount,
            alterCount: localResult.alterCount
        )
        metadata.save(to: settingsDefaults)
        ruleSyncMetadata = metadata
        liveReloadNotice = nil
        return .syncedOffline(metadata, changed: localResult.changed)
    }

    /// Removes the cached upstream ruleset and reloads layered rules (live when connected,
    /// locally when disconnected).
    @discardableResult
    func resetUpstreamRules() async -> RuleOperationOutcome {
        guard !isRuleOperationInProgress else {
            return .failed(L10n.string("rules.error.busy"))
        }
        isRuleOperationInProgress = true
        defer { isRuleOperationInProgress = false }

        if isConnected {
            if let data = await sendTunnelCommand("resetUpstreamRules"),
               let response = try? JSONDecoder().decode(TunnelRuleIPCResponse.self, from: data)
            {
                if response.ok && !response.requiresReconnect {
                    RuleSyncMetadata.clear(in: settingsDefaults)
                    ruleSyncMetadata = nil
                    liveReloadNotice = nil
                    return .appliedLive(matchDomainsCount: response.matchDomainsCount)
                }
                if response.requiresReconnect {
                    RuleSyncMetadata.clear(in: settingsDefaults)
                    ruleSyncMetadata = nil
                    let detail = response.error?.trimmingCharacters(in: .whitespacesAndNewlines)
                    let message = (detail?.isEmpty == false)
                        ? detail!
                        : L10n.string("rules.notice.reconnectRequired")
                    hasPendingConfigChanges = true
                    liveReloadNotice = message
                    return .savedNeedsReconnect(message)
                }
                return .failed(response.error ?? L10n.string("rules.error.resetFailed"))
            }

            let localHandler = localResetUpstreamRulesHandler
            let localResult = await Task.detached(priority: .userInitiated) {
                localHandler()
            }.value
            guard localResult.ok else {
                return .failed(localResult.error ?? L10n.string("rules.error.resetFailed"))
            }
            RuleSyncMetadata.clear(in: settingsDefaults)
            ruleSyncMetadata = nil
            let notice = L10n.string("rules.notice.tunnelUnavailable")
            hasPendingConfigChanges = true
            liveReloadNotice = notice
            return .savedNeedsReconnect(notice)
        }

        let localHandler = localResetUpstreamRulesHandler
        let localResult = await Task.detached(priority: .userInitiated) {
            localHandler()
        }.value
        guard localResult.ok else {
            return .failed(localResult.error ?? L10n.string("rules.error.resetFailed"))
        }
        RuleSyncMetadata.clear(in: settingsDefaults)
        ruleSyncMetadata = nil
        liveReloadNotice = nil
        return .savedOffline
    }

    private func syncAppliedRuleFields() {
        guard var applied = appliedSettings else { return }
        applied.customRulesJSON = settings.customRulesJSON
        applied.excludeDomains = settings.excludeDomains
        applied.ruleUpdateURLs = settings.ruleUpdateURLs
        appliedSettings = applied
    }

    private var hasTunnelIPCChannel: Bool {
        providerMessageSender != nil || (manager?.connection is NETunnelProviderSession)
    }
    private func sendTunnelCommand(_ command: String, timeoutSeconds: TimeInterval? = nil) async -> Data? {
        if let providerMessageSender {
            guard let timeoutSeconds, timeoutSeconds > 0 else {
                return await providerMessageSender(command)
            }
            return await withCheckedContinuation { continuation in
                let state = OSAllocatedUnfairLock(initialState: false)
                let finish: @Sendable (Data?) -> Void = { data in
                    let shouldResume = state.withLock { resumed -> Bool in
                        if resumed { return false }
                        resumed = true
                        return true
                    }
                    if shouldResume {
                        continuation.resume(returning: data)
                    }
                }
                let senderTask = Task { @MainActor in
                    let data = await providerMessageSender(command)
                    finish(data)
                }
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeoutSeconds) {
                    senderTask.cancel()
                    finish(nil)
                }
            }
        }
        guard let session = manager?.connection as? NETunnelProviderSession else {
            return nil
        }
        return await sendProviderMessage(command, session: session, timeoutSeconds: timeoutSeconds)
    }

    /// Resolves live tunnel service status and recent log lines for diagnostic report export.
    /// Uses bounded async IPC when the VPN is connected, falling back to `tunnel.log` if IPC
    /// returns empty data or when the VPN is disconnected.
    func collectDiagnosticSnapshot(
        ipcTimeoutSeconds: TimeInterval = VPNManager.diagnosticIPCTimeoutSeconds
    ) async -> DiagnosticSnapshot {
        let maxLines = Self.diagnosticMaxLogLines
        guard vpnStatus == .connected else {
            let fallbackLogs = await readDiagnosticFallbackLogs(maxLines: maxLines)
            return DiagnosticSnapshot(serviceStatus: "stopped", recentLogs: fallbackLogs)
        }

        async let statusDataTask = sendTunnelCommand("status", timeoutSeconds: ipcTimeoutSeconds)
        async let logsDataTask = sendTunnelCommand("logs", timeoutSeconds: ipcTimeoutSeconds)
        let (statusData, logsData) = await (statusDataTask, logsDataTask)

        let serviceStatus: String
        if let statusData,
           let decoded = try? JSONDecoder().decode(ProxyStatus.self, from: statusData)
        {
            if proxyStatus != decoded {
                proxyStatus = decoded
            }
            if !hasReceivedProxyStatus {
                hasReceivedProxyStatus = true
            }
            let hasError = !decoded.lastError.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            serviceStatus = (decoded.running && !hasError) ? "running" : "degraded"
        } else {
            serviceStatus = isProxyDegraded ? "degraded" : "running"
        }

        var recentLogs: [String] = []
        if let logsData,
           let rawLogs = String(data: logsData, encoding: .utf8)
        {
            recentLogs = Self.extractRecentLogLines(from: rawLogs, maxLines: maxLines)
        }
        if recentLogs.isEmpty {
            recentLogs = await readDiagnosticFallbackLogs(maxLines: maxLines)
        }

        return DiagnosticSnapshot(serviceStatus: serviceStatus, recentLogs: recentLogs)
    }

    private func readDiagnosticFallbackLogs(maxLines: Int) async -> [String] {
        let reader = fallbackLogReader
        let raw = await Task.detached(priority: .utility) {
            reader(maxLines)
        }.value
        return Self.extractRecentLogLines(from: raw, maxLines: maxLines)
    }

    private static func extractRecentLogLines(from raw: String, maxLines: Int) -> [String] {
        guard maxLines > 0 else { return [] }
        let lines = raw
            .split(whereSeparator: \.isNewline)
            .map { String($0) }
            .filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        if lines.count <= maxLines {
            return lines
        }
        return Array(lines.suffix(maxLines))
    }

    func exportLogsText() -> String {
        logEntries.map(\.rawLine).joined(separator: "\n")
    }

    func exportSettingsBackupData() throws -> Data {
        try settings.exportBackupData()
    }

    func previewSettingsBackup(
        from data: Data,
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) throws -> SettingsBackupImportPreview {
        try SnirectSettings.previewBackup(from: data, mergingInto: settings, locale: locale)
    }

    func applyImportedSettings(_ imported: SnirectSettings) {
        updateSettings { $0 = imported }
    }

    func resetSettingsToDefaults() {
        updateSettings { $0 = SnirectSettings() }
    }

    // MARK: - User Actions

    func toggleVPN() {
        setVPNEnabled(!isConnectedOrTransitioning)
    }

    func setVPNEnabled(_ enabled: Bool, bypassCATrustCheck: Bool = false) {
        guard !isBusy else { return }

        Task {
            await performSetVPNEnabled(enabled, bypassCATrustCheck: bypassCATrustCheck)
        }
    }

    func performSetVPNEnabled(_ enabled: Bool, bypassCATrustCheck: Bool = false) async {
        guard !isBusy else { return }

        activeError = nil
        isBusy = true
        defer { isBusy = false }

        do {
            if enabled {
                guard !isConnectedOrTransitioning else { return }
                guard await ensureCATrustBeforeConnect(bypass: bypassCATrustCheck) else {
                    return
                }

                if let tunnelStartHandler {
                    try await runTunnelStartup {
                        try await tunnelStartHandler(settings, false)
                    }
                    return
                }

                let controller = try await resolveTunnelManager(onDemandEnabled: settings.onDemandEnabled)
                switch controller.connectionStatus {
                case .connected, .connecting, .reasserting:
                    return
                default:
                    try await startTunnel(on: controller)
                }
            } else {
                if let tunnelStopHandler {
                    isUserInitiatedDisconnect = true
                    isExpectingConnection = false
                    lastDisconnectError = nil
                    try await tunnelStopHandler()
                    return
                }

                guard let controller = try await resolveExistingTunnelManagerForStop() else {
                    return
                }

                if controller.isOnDemandEnabled {
                    // Suspend On Demand before stopping so iOS does not immediately restart the tunnel.
                    controller.isOnDemandEnabled = false
                    try await controller.savePreferences()
                    try await controller.loadPreferences()
                }

                switch controller.connectionStatus {
                case .connected, .connecting, .reasserting:
                    isUserInitiatedDisconnect = true
                    isExpectingConnection = false
                    lastDisconnectError = nil
                    controller.stopTunnel()
                default:
                    return
                }
            }
        } catch {
            isExpectingConnection = false
            lastDisconnectError = error.localizedDescription
            activeError = .startFailed(error.localizedDescription)
        }
    }

    func reconnect(bypassCATrustCheck: Bool = false) {
        guard !isBusy else { return }

        Task {
            await performReconnect(bypassCATrustCheck: bypassCATrustCheck)
        }
    }

    func performReconnect(bypassCATrustCheck: Bool = false) async {
        guard !isBusy else { return }

        activeError = nil
        isBusy = true
        defer { isBusy = false }

        do {
            guard await ensureCATrustBeforeConnect(bypass: bypassCATrustCheck) else {
                return
            }

            if let tunnelStartHandler {
                try await runTunnelStartup {
                    try await tunnelStartHandler(settings, true)
                }
                return
            }

            // Suspend On Demand before stopping so iOS does not race with the reconnect polling loop.
            let controller = try await resolveTunnelManager(onDemandEnabled: false)
            if controller.connectionStatus != .disconnected && controller.connectionStatus != .invalid {
                isUserInitiatedDisconnect = true
                isExpectingConnection = false
                controller.stopTunnel()
                for _ in 0..<30 {
                    if controller.connectionStatus == .disconnected || controller.connectionStatus == .invalid {
                        break
                    }
                    try? await Task.sleep(for: .milliseconds(100))
                }
            }

            // Restore On Demand rules and enabled state from saved settings before starting.
            if applyOnDemandConfiguration(to: controller, enabled: settings.onDemandEnabled) {
                try await controller.savePreferences()
                try await controller.loadPreferences()
            }

            try await startTunnel(on: controller)
        } catch {
            isExpectingConnection = false
            lastDisconnectError = error.localizedDescription
            activeError = .reconnectFailed(error.localizedDescription)
        }
    }

    private func runTunnelStartup(_ start: () async throws -> Void) async throws {
        isUserInitiatedDisconnect = false
        isExpectingConnection = true
        lastDisconnectError = nil
        hasReceivedProxyStatus = false
        settings.save(to: settingsDefaults)
        try await start()
        appliedSettings = settings
        hasPendingConfigChanges = false
    }

    private func startTunnel(on controller: TunnelManagerControlling) async throws {
        if tunnelManagerProvider == nil {
            triggerWirelessDataPermissionAsync()
        }
        try await runTunnelStartup {
            let options: [String: NSObject] = [
                "configJSON": settings.toConfigJSON() as NSString,
            ]
            try controller.startTunnel(options: options)
        }
    }

    func dismissCATrustGuard() {
        isShowingCATrustGuard = false
    }

    private func ensureCATrustBeforeConnect(bypass: Bool) async -> Bool {
        if bypass {
            isShowingCATrustGuard = false
            return true
        }

        let resolvedStatus: CATrustStatus
        if caTrustStatus == .trusted {
            resolvedStatus = .trusted
        } else {
            resolvedStatus = await refreshCATrustStatus()
        }

        if resolvedStatus.needsSetup {
            isShowingCATrustGuard = true
            return false
        }

        isShowingCATrustGuard = false
        return true
    }

    func clearLogs() async {
        invalidateInFlightLogFetch()
        resetLogCursor()
        if !logEntries.isEmpty {
            logEntries = []
        }
        if vpnStatus == .connected && hasTunnelIPCChannel {
            _ = await sendTunnelCommand("clearLogs")
        }
        let clearHandler = localClearLogsHandler
        await Task.detached(priority: .utility) {
            clearHandler()
        }.value
        invalidateInFlightLogFetch()
        resetLogCursor()
        if !logEntries.isEmpty {
            logEntries = []
        }
    }

    func checkForUpdates() async -> UpdateCheckResult {
        let currentVersion = Self.currentAppVersion
        return await Task.detached(priority: .userInitiated) {
            SnirectCoreBridge.checkUpdate(currentVersion: currentVersion)
        }.value
    }

    @discardableResult
    func refreshCATrustStatus() async -> CATrustStatus {
        isCheckingCATrust = true
        defer { isCheckingCATrust = false }

        let evaluator = caTrustEvaluator
        let status = await Task.detached(priority: .userInitiated) {
            evaluator()
        }.value

        caTrustStatus = status
        if status == .trusted && certServerURL != nil {
            stopCertServer()
        }
        return status
    }

    func installRootCA() {
        activeError = nil

        Task { [weak self] in
            let result = await Task.detached(priority: .userInitiated) { () -> CertServerResult in
                SnirectCoreBridge.configureSharedDataDir()
                return SnirectCoreBridge.startCertServer()
            }.value

            guard let self else { return }
            guard result.ok, let urlString = result.url, let url = URL(string: urlString) else {
                if let err = result.error, !err.isEmpty {
                    self.activeError = .raw(err)
                } else {
                    self.activeError = .certServerStartFailed
                }
                return
            }

            self.certServerURL = urlString
            self.beginCertBackgroundTask()
            self.scheduleCertServerExpiry(expectedURL: urlString)

            if self.caTrustStatus == .notGenerated || self.caTrustStatus == .unknown {
                await self.refreshCATrustStatus()
            }

            UIApplication.shared.open(url) { [weak self] success in
                if !success {
                    Task { @MainActor [weak self] in
                        self?.activeError = .openSafariFailed(urlString)
                    }
                }
            }
        }
    }

    func openCertServerURL() {
        guard let urlString = certServerURL, let url = URL(string: urlString) else {
            installRootCA()
            return
        }

        UIApplication.shared.open(url) { [weak self] success in
            if !success {
                Task { @MainActor [weak self] in
                    self?.activeError = .openSafariFailed(urlString)
                }
            }
        }
    }

    func stopCertServer() {
        certServerExpiryTask?.cancel()
        certServerExpiryTask = nil
        Task.detached(priority: .utility) {
            _ = SnirectCoreBridge.stopCertServer()
        }
        certServerURL = nil
        endCertBackgroundTask()
    }

    func copyRootCAPEM() async -> Bool {
        let pem = await Task.detached(priority: .userInitiated) { () -> String in
            SnirectCoreBridge.configureSharedDataDir()
            return SnirectCoreBridge.getCACertPEM()
        }.value

        let trimmed = pem.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            activeError = .caNotGenerated
            return false
        }

        UIPasteboard.general.string = trimmed
        return true
    }

    func openSystemSettings() {
        guard let url = URL(string: UIApplication.openSettingsURLString) else { return }
        UIApplication.shared.open(url)
    }

    func clearError() {
        activeError = nil
    }

    func setSceneActive(_ active: Bool) {
        guard isSceneActive != active else { return }
        isSceneActive = active
        if active {
            Task { await refreshCATrustStatus() }
            Task {
                await syncManagerStatus()
                await refreshStatus(includeLogs: isLogsVisible)
                if vpnStatus == .connected && isLogsVisible {
                    startPolling(delayFirstTick: true)
                }
            }
        } else {
            stopPolling()
        }
    }

    func setLogsVisible(_ visible: Bool) {
        guard isLogsVisible != visible else { return }
        isLogsVisible = visible
        if visible && isSceneActive {
            if vpnStatus == .connected {
                startPolling(delayFirstTick: false)
            } else {
                Task { await refreshLogs() }
            }
        } else {
            stopPolling()
        }
    }

    func refreshStatusAndLogs() async {
        await refreshStatus(includeLogs: true, isUserInitiated: true)
    }

    func refreshStatus(includeLogs: Bool, isUserInitiated: Bool = false) async {
        if isUserInitiated {
            userRefreshCount += 1
            isRefreshing = true
        }
        defer {
            if isUserInitiated {
                userRefreshCount = max(0, userRefreshCount - 1)
                isRefreshing = userRefreshCount > 0
            }
        }

        guard vpnStatus == .connected, hasTunnelIPCChannel else {
            if vpnStatus != .connected {
                let emptyStatus = ProxyStatus()
                if proxyStatus != emptyStatus {
                    proxyStatus = emptyStatus
                }
            }
            if includeLogs {
                await refreshLogs()
            }
            return
        }

        if let statusData = await sendTunnelCommand("status"),
           let decoded = try? JSONDecoder().decode(ProxyStatus.self, from: statusData)
        {
            if proxyStatus != decoded {
                proxyStatus = decoded
            }
            if !hasReceivedProxyStatus {
                hasReceivedProxyStatus = true
            }
        }

        if includeLogs {
            await refreshLogs()
        }
    }

    private func refreshLogs() async {
        if let existingTask = inFlightLogFetchTask {
            await existingTask.value
            return
        }

        let epoch = logFetchEpoch
        let task = Task { [weak self] in
            guard let self else { return }
            await self.performLogFetch(epoch: epoch)
        }
        inFlightLogFetchTask = task
        await task.value
        if inFlightLogFetchTask == task {
            inFlightLogFetchTask = nil
        }
    }

    private func performLogFetch(epoch: UInt64) async {
        guard epoch == logFetchEpoch, !Task.isCancelled else { return }

        guard vpnStatus == .connected, hasTunnelIPCChannel else {
            await fetchFallbackLogs(epoch: epoch)
            return
        }

        let afterSeq = hasLogCursor ? lastLogSeq : 0
        if let deltaData = await sendTunnelCommand("logs:\(afterSeq)") {
            guard epoch == logFetchEpoch, !Task.isCancelled else { return }

            let snapshotHasCursor = hasLogCursor
            let snapshotGeneration = lastLogGeneration
            let snapshotSeq = lastLogSeq
            let snapshotNextID = nextLogEntryID

            let decodedResult = await Task.detached(priority: .userInitiated) { () -> DecodedLogDeltaResult? in
                guard let delta = try? JSONDecoder().decode(LogDelta.self, from: deltaData) else {
                    return nil
                }
                let generationChanged = snapshotHasCursor && delta.generation != snapshotGeneration
                let shouldReset = !snapshotHasCursor || delta.reset || generationChanged
                if !shouldReset && delta.generation == snapshotGeneration && delta.nextSeq <= snapshotSeq {
                    return .stale
                }
                let startingID = shouldReset ? 0 : snapshotNextID
                let parsed = LogParser.parseLines(delta.lines, startingID: startingID)
                return .apply(delta: delta, parsedEntries: parsed)
            }.value

            guard epoch == logFetchEpoch, !Task.isCancelled else { return }

            if let decodedResult {
                switch decodedResult {
                case .stale:
                    return
                case let .apply(delta, parsedEntries):
                    applyLogDelta(delta, parsedEntries: parsedEntries)
                    return
                }
            }
        }

        guard epoch == logFetchEpoch, !Task.isCancelled else { return }

        if let logsData = await sendTunnelCommand("logs") {
            guard epoch == logFetchEpoch, !Task.isCancelled else { return }

            let parsed = await Task.detached(priority: .utility) { () -> [LogEntry]? in
                guard let text = String(data: logsData, encoding: .utf8), !text.isEmpty else {
                    return nil
                }
                return LogParser.parse(text)
            }.value

            guard epoch == logFetchEpoch, !Task.isCancelled else { return }

            if let parsed {
                resetLogCursor()
                applyParsedFallbackLogs(parsed)
                return
            }
        }

        await fetchFallbackLogs(epoch: epoch)
    }

    private func fetchFallbackLogs(epoch: UInt64) async {
        let reader = fallbackLogReader
        let parsed = await Task.detached(priority: .utility) { () -> [LogEntry] in
            let fallback = reader(250)
            return LogParser.parse(fallback)
        }.value
        guard epoch == logFetchEpoch, !Task.isCancelled else { return }
        resetLogCursor()
        applyParsedFallbackLogs(parsed)
    }

    // MARK: - Private

    private var wirelessProbeDefaults: UserDefaults {
        settingsDefaults ?? .standard
    }

    private var hasCompletedWirelessProbe: Bool {
        wirelessProbeDefaults.bool(forKey: Self.wirelessProbeCompletedDefaultsKey)
    }

    private func setWirelessProbeCompleted(_ completed: Bool) {
        if completed {
            wirelessProbeDefaults.set(true, forKey: Self.wirelessProbeCompletedDefaultsKey)
        } else {
            wirelessProbeDefaults.removeObject(forKey: Self.wirelessProbeCompletedDefaultsKey)
        }
    }

    private func handleCellularDataRestrictionUpdate(_ state: CTCellularDataRestrictedState) {
        switch state {
        case .notRestricted:
            setWirelessProbeCompleted(true)
        case .restricted:
            setWirelessProbeCompleted(false)
        case .restrictedStateUnknown:
            break
        @unknown default:
            break
        }
    }

    /// Triggers iOS's native "Allow Wireless Data" prompt on CH/A devices asynchronously
    /// without blocking tunnel startup. PacketTunnelProvider extensions cannot show this
    /// prompt themselves and otherwise fail all outbound dials with EHOSTUNREACH ("no route to host").
    @discardableResult
    func triggerWirelessDataPermissionAsync() -> Task<Void, Never>? {
        switch cellularDataStateProvider.restrictedState {
        case .notRestricted:
            setWirelessProbeCompleted(true)
            return nil
        case .restrictedStateUnknown:
            if hasCompletedWirelessProbe {
                return nil
            }
        case .restricted:
            setWirelessProbeCompleted(false)
        @unknown default:
            if hasCompletedWirelessProbe {
                return nil
            }
        }

        if let existingTask = wirelessProbeTask {
            return existingTask
        }

        let executor = wirelessProbeExecutor
        let task = Task(priority: .utility) { [weak self] in
            defer { self?.wirelessProbeTask = nil }
            guard let url = URL(string: "https://captive.apple.com/hotspot-detect.html") else { return }
            var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 3.0)
            req.httpMethod = "HEAD"
            do {
                try await executor(req)
                guard !Task.isCancelled else { return }
                self?.setWirelessProbeCompleted(true)
            } catch {
                // Leave the completion flag unset so offline or blocked launches retry.
            }
        }
        wirelessProbeTask = task
        return task
    }

    private func invalidateInFlightLogFetch() {
        logFetchEpoch &+= 1
        inFlightLogFetchTask?.cancel()
        inFlightLogFetchTask = nil
    }

    private func resetLogCursor() {
        logFetchEpoch &+= 1
        lastLogSeq = 0
        lastLogGeneration = 0
        hasLogCursor = false
        nextLogEntryID = 0
    }

    func applyLogDelta(_ delta: LogDelta, parsedEntries: [LogEntry]? = nil) {
        let generationChanged = hasLogCursor && delta.generation != lastLogGeneration
        let shouldReset = !hasLogCursor || delta.reset || generationChanged

        if !shouldReset && delta.generation == lastLogGeneration && delta.nextSeq <= lastLogSeq {
            return
        }

        lastLogSeq = delta.nextSeq
        lastLogGeneration = delta.generation
        hasLogCursor = true

        if shouldReset {
            let parsed: [LogEntry]
            if let parsedEntries,
               parsedEntries.isEmpty || parsedEntries.first?.id == 0
            {
                parsed = parsedEntries
            } else {
                parsed = LogParser.parseLines(delta.lines, startingID: 0)
            }
            nextLogEntryID = parsed.count
            if parsed != logEntries {
                logEntries = parsed
            }
            return
        }

        guard !delta.lines.isEmpty else { return }

        let appended: [LogEntry]
        if let parsedEntries,
           parsedEntries.isEmpty || parsedEntries.first?.id == nextLogEntryID
        {
            appended = parsedEntries
        } else {
            appended = LogParser.parseLines(delta.lines, startingID: nextLogEntryID)
        }
        guard !appended.isEmpty else { return }
        nextLogEntryID += appended.count

        var combined = logEntries
        combined.append(contentsOf: appended)
        if combined.count > Self.maxCachedLogEntries {
            combined.removeFirst(combined.count - Self.maxCachedLogEntries)
        }
        logEntries = combined
    }

    private func applyParsedFallbackLogs(_ parsed: [LogEntry]) {
        nextLogEntryID = parsed.count
        if parsed != logEntries {
            logEntries = parsed
        }
    }

    private func syncManagerStatus() async {
        if let existing = manager {
            try? await existing.loadFromPreferences()
            if existing.connection.status != vpnStatus {
                handleStatusChange(existing.connection.status, connection: existing.connection)
            }
        } else {
            await loadManager()
        }
    }

    private func loadManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == SnirectConstants.tunnelBundleID
            }) {
                manager = existing
                if existing.connection.status == .connected && appliedSettings == nil {
                    appliedSettings = settings
                }
                handleStatusChange(existing.connection.status, connection: existing.connection)
            } else {
                vpnStatus = .disconnected
            }
        } catch {
            activeError = .loadConfigFailed(error.localizedDescription)
        }
    }

    private static let tunnelServerAddress = "198.18.0.2"
    private static let tunnelLocalizedDescription = "Snirect"

    private func desiredOnDemandConfiguration(enabled: Bool) -> (isEnabled: Bool, rules: [NEOnDemandRule]) {
        let rules = Self.makeOnDemandRules(for: settings)
        let isEnabled = enabled && settings.onDemandEnabled && caTrustStatus == .trusted && !rules.isEmpty
        return (isEnabled, rules)
    }

    @discardableResult
    private func applyOnDemandConfiguration(
        to controller: TunnelManagerControlling,
        enabled: Bool
    ) -> Bool {
        let desired = desiredOnDemandConfiguration(enabled: enabled)
        let rulesChanged = !OnDemandRules.rulesEqual(controller.onDemandRules, desired.rules)
        let enabledChanged = controller.isOnDemandEnabled != desired.isEnabled
        guard rulesChanged || enabledChanged else {
            return false
        }
        if rulesChanged {
            controller.onDemandRules = desired.rules
        }
        if enabledChanged {
            controller.isOnDemandEnabled = desired.isEnabled
        }
        return true
    }

    @discardableResult
    static func applyProfileConfiguration(
        to target: NETunnelProviderManager,
        isNewProfile: Bool,
        onDemandEnabled: Bool,
        onDemandRules: [NEOnDemandRule]
    ) -> Bool {
        var needsSave = isNewProfile

        let existingProto = target.protocolConfiguration as? NETunnelProviderProtocol
        if isNewProfile
            || existingProto?.providerBundleIdentifier != SnirectConstants.tunnelBundleID
            || existingProto?.serverAddress != tunnelServerAddress
        {
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = SnirectConstants.tunnelBundleID
            proto.serverAddress = tunnelServerAddress
            target.protocolConfiguration = proto
            needsSave = true
        }

        if target.localizedDescription != tunnelLocalizedDescription {
            target.localizedDescription = tunnelLocalizedDescription
            needsSave = true
        }

        if !target.isEnabled {
            target.isEnabled = true
            needsSave = true
        }

        if isNewProfile || !OnDemandRules.rulesEqual(target.onDemandRules, onDemandRules) {
            target.onDemandRules = onDemandRules
            needsSave = true
        }

        if isNewProfile || target.isOnDemandEnabled != onDemandEnabled {
            target.isOnDemandEnabled = onDemandEnabled
            needsSave = true
        }

        return needsSave
    }

    private func resolveTunnelManager(onDemandEnabled: Bool) async throws -> TunnelManagerControlling {
        if let tunnelManagerProvider {
            let controller = try await tunnelManagerProvider()
            injectedTunnelManager = controller
            if applyOnDemandConfiguration(to: controller, enabled: onDemandEnabled) {
                try await controller.savePreferences()
                try await controller.loadPreferences()
            }
            return controller
        }
        let target = try await ensureManager(onDemandEnabled: onDemandEnabled)
        return SystemTunnelManagerController(target)
    }

    private func resolveExistingTunnelManagerForStop() async throws -> TunnelManagerControlling? {
        if let tunnelManagerProvider {
            let controller = try await tunnelManagerProvider()
            injectedTunnelManager = controller
            return controller
        }
        if let existing = manager {
            return SystemTunnelManagerController(existing)
        }
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        if let existing = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == SnirectConstants.tunnelBundleID
        }) {
            manager = existing
            return SystemTunnelManagerController(existing)
        }
        return nil
    }

    private func ensureManager(onDemandEnabled: Bool) async throws -> NETunnelProviderManager {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        let existing = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == SnirectConstants.tunnelBundleID
        })
        let target = existing ?? NETunnelProviderManager()
        let desiredOnDemand = desiredOnDemandConfiguration(enabled: onDemandEnabled)

        let needsSave = Self.applyProfileConfiguration(
            to: target,
            isNewProfile: existing == nil,
            onDemandEnabled: desiredOnDemand.isEnabled,
            onDemandRules: desiredOnDemand.rules
        )

        if needsSave {
            try await target.saveToPreferences()
            try await target.loadFromPreferences()
        }

        manager = target
        handleStatusChange(target.connection.status, connection: target.connection)
        return target
    }

    private func handleStatusChange(_ newStatus: NEVPNStatus, connection: NEVPNConnection? = nil) {
        let previousStatus = vpnStatus
        vpnStatus = newStatus

        if newStatus != previousStatus {
            TunnelControlReloader.reloadTunnelControl()
        }

        if manager == nil, newStatus == .connected || newStatus == .connecting || newStatus == .reasserting {
            Task { [weak self] in
                await self?.loadManager()
            }
        }

        if newStatus == .connected {
            isUserInitiatedDisconnect = false
            isExpectingConnection = false
            lastDisconnectError = nil
            if appliedSettings == nil {
                appliedSettings = settings
            }
            if isSceneActive {
                Task { await refreshStatus(includeLogs: isLogsVisible) }
                if isLogsVisible {
                    startPolling(delayFirstTick: true)
                }
            }
        } else {
            if newStatus == .connecting || newStatus == .reasserting {
                lastDisconnectError = nil
                hasReceivedProxyStatus = false
            } else if newStatus == .disconnected || newStatus == .invalid {
                hasPendingConfigChanges = false
                appliedSettings = nil
                hasReceivedProxyStatus = false
                let emptyStatus = ProxyStatus()
                if proxyStatus != emptyStatus {
                    proxyStatus = emptyStatus
                }
                invalidateInFlightLogFetch()
                resetLogCursor()

                let wasUserInitiated = isUserInitiatedDisconnect
                let wasExpectingConnection = isExpectingConnection
                isUserInitiatedDisconnect = false
                isExpectingConnection = false

                let transitionedFromActive = previousStatus == .connecting
                    || previousStatus == .reasserting
                    || previousStatus == .connected
                    || previousStatus == .disconnecting
                if !wasUserInitiated,
                   (wasExpectingConnection || transitionedFromActive),
                   let activeConnection = connection ?? manager?.connection
                {
                    Task { [weak self] in
                        await self?.loadLastDisconnectError(from: activeConnection)
                    }
                }
            }
            stopPolling()
            if isSceneActive {
                Task { await refreshStatus(includeLogs: isLogsVisible) }
            }
        }
    }

    private func loadLastDisconnectError(from connection: NEVPNConnection) async {
        let disconnectError: Error? = await withCheckedContinuation { continuation in
            connection.fetchLastDisconnectError { error in
                continuation.resume(returning: error)
            }
        }
        guard let disconnectError else { return }
        guard vpnStatus == .disconnected || vpnStatus == .invalid else { return }
        let message = disconnectError.localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !message.isEmpty else { return }
        lastDisconnectError = message
    }

    private func startPolling(delayFirstTick: Bool = false) {
        guard isSceneActive, vpnStatus == .connected, isLogsVisible else {
            stopPolling()
            return
        }
        guard pollTask == nil else { return }
        pollTask = Task { [weak self] in
            if delayFirstTick {
                do {
                    try await Task.sleep(for: .seconds(Self.logPollIntervalSeconds))
                } catch {
                    return
                }
            }
            while !Task.isCancelled {
                guard let self else { return }
                await self.refreshLogs()
                do {
                    try await Task.sleep(for: .seconds(Self.logPollIntervalSeconds))
                } catch {
                    break
                }
            }
        }
    }

    private func stopPolling() {
        pollTask?.cancel()
        pollTask = nil
    }

    private func sendProviderMessage(
        _ command: String,
        session: NETunnelProviderSession,
        timeoutSeconds: TimeInterval? = nil
    ) async -> Data? {
        await withCheckedContinuation { continuation in
            let state = OSAllocatedUnfairLock(initialState: false)
            let finish: @Sendable (Data?) -> Void = { data in
                let shouldResume = state.withLock { resumed -> Bool in
                    if resumed { return false }
                    resumed = true
                    return true
                }
                if shouldResume {
                    continuation.resume(returning: data)
                }
            }

            if let timeoutSeconds, timeoutSeconds > 0 {
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeoutSeconds) {
                    finish(nil)
                }
            }

            do {
                try session.sendProviderMessage(Data(command.utf8)) { data in
                    finish(data)
                }
            } catch {
                finish(nil)
            }
        }
    }

    private func scheduleCertServerExpiry(expectedURL: String) {
        certServerExpiryTask?.cancel()
        certServerExpiryTask = Task { [weak self] in
            do {
                try await Task.sleep(for: .seconds(300))
            } catch {
                return
            }
            guard let self, self.certServerURL == expectedURL else { return }
            self.certServerURL = nil
            self.endCertBackgroundTask()
        }
    }

    private func beginCertBackgroundTask() {
        endCertBackgroundTask()
        certBackgroundTaskID = UIApplication.shared.beginBackgroundTask(withName: "SnirectCertServer") { [weak self] in
            Task { @MainActor [weak self] in
                self?.stopCertServer()
            }
        }
    }

    private func endCertBackgroundTask() {
        if certBackgroundTaskID != .invalid {
            UIApplication.shared.endBackgroundTask(certBackgroundTaskID)
            certBackgroundTaskID = .invalid
        }
    }
}
