import Foundation
import NetworkExtension
#if canImport(WidgetKit)
import WidgetKit
#endif

/// Normalized connection state for the Snirect Packet Tunnel, shared across the app,
/// AppIntents, and the iOS 18 Control Center widget extension.
public enum TunnelConnectionState: String, Equatable, Hashable, Sendable {
    case connected
    case connecting
    case reasserting
    case disconnecting
    case disconnected

    public init(vpnStatus: NEVPNStatus) {
        switch vpnStatus {
        case .connected:
            self = .connected
        case .connecting:
            self = .connecting
        case .reasserting:
            self = .reasserting
        case .disconnecting:
            self = .disconnecting
        case .disconnected, .invalid:
            self = .disconnected
        @unknown default:
            self = .disconnected
        }
    }

    /// True when the tunnel is connected or actively establishing a connection.
    public var isActive: Bool {
        switch self {
        case .connected, .connecting, .reasserting:
            return true
        case .disconnecting, .disconnected:
            return false
        }
    }

    public var isTransitioning: Bool {
        switch self {
        case .connecting, .reasserting, .disconnecting:
            return true
        case .connected, .disconnected:
            return false
        }
    }

    public var displayName: String {
        displayName(locale: AppLanguagePreference.resolvedLocale)
    }

    public func displayName(locale: Locale) -> String {
        switch self {
        case .connected:
            return CoreL10n.string("tunnel.state.connected", locale: locale)
        case .connecting, .reasserting:
            return CoreL10n.string("tunnel.state.connecting", locale: locale)
        case .disconnecting:
            return CoreL10n.string("tunnel.state.disconnecting", locale: locale)
        case .disconnected:
            return CoreL10n.string("tunnel.state.disconnected", locale: locale)
        }
    }
}

public enum TunnelControlError: Error, LocalizedError, CustomLocalizedStringResourceConvertible, Equatable, Sendable {
    case caNotGenerated
    case caUntrusted
    case vpnNotConfigured
    case loadFailed(String)
    case startFailed(String)

    public var errorDescription: String? {
        localizedMessage(locale: AppLanguagePreference.resolvedLocale)
    }

    public var localizedStringResource: LocalizedStringResource {
        LocalizedStringResource(stringLiteral: localizedMessage(locale: AppLanguagePreference.resolvedLocale))
    }

    public func localizedMessage(locale: Locale) -> String {
        switch self {
        case .caNotGenerated:
            return CoreL10n.string("tunnel.error.caNotGenerated", locale: locale)
        case .caUntrusted:
            return CoreL10n.string("tunnel.error.caUntrusted", locale: locale)
        case .vpnNotConfigured:
            return CoreL10n.string("tunnel.error.vpnNotConfigured", locale: locale)
        case .loadFailed(let detail):
            return CoreL10n.format("tunnel.error.loadFailed", locale: locale, detail)
        case .startFailed(let detail):
            return CoreL10n.format("tunnel.error.startFailed", locale: locale, detail)
        }
    }
}

/// Reloads the iOS 18 Control Center toggle control when tunnel state changes.
public enum TunnelControlReloader {
    public static func reloadTunnelControl() {
        #if canImport(WidgetKit)
        if #available(iOS 18.0, *) {
            ControlCenter.shared.reloadControls(ofKind: SnirectConstants.tunnelControlWidgetKind)
        }
        #endif
    }
}

/// Abstraction over `NETunnelProviderManager` for querying, starting, and stopping
/// the Snirect tunnel outside `VPNManager` UI state.
public protocol TunnelManagerClient: Sendable {
    func currentStatus() async throws -> TunnelConnectionState?
    func startTunnel(settings: SnirectSettings) async throws -> TunnelConnectionState
    func stopTunnel() async throws -> TunnelConnectionState
}

internal protocol TunnelManagerSingleLoadClient: TunnelManagerClient {
    func startTunnel(
        verifyTrust: @Sendable () throws -> Void,
        loadSettings: @Sendable () -> SnirectSettings
    ) async throws -> TunnelConnectionState

    func toggleTunnel(
        verifyTrust: @Sendable () throws -> Void,
        loadSettings: @Sendable () -> SnirectSettings
    ) async throws -> TunnelConnectionState
}

internal protocol TunnelProviderManagerAdapting: AnyObject, Sendable {
    var isEnabled: Bool { get set }
    var isOnDemandEnabled: Bool { get set }
    var onDemandRules: [NEOnDemandRule]? { get set }
    var connectionStatus: NEVPNStatus { get }
    func saveToPreferences() async throws
    func loadFromPreferences() async throws
    func startVPNTunnel(options: [String: NSObject]?) throws
    func stopVPNTunnel()
}

private final class SystemTunnelProviderManagerAdapter: TunnelProviderManagerAdapting, @unchecked Sendable {
    private let manager: NETunnelProviderManager

    init(_ manager: NETunnelProviderManager) {
        self.manager = manager
    }

    var isEnabled: Bool {
        get { manager.isEnabled }
        set { manager.isEnabled = newValue }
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

    func saveToPreferences() async throws {
        try await manager.saveToPreferences()
    }

    func loadFromPreferences() async throws {
        try await manager.loadFromPreferences()
    }

    func startVPNTunnel(options: [String: NSObject]?) throws {
        try manager.connection.startVPNTunnel(options: options)
    }

    func stopVPNTunnel() {
        manager.connection.stopVPNTunnel()
    }
}

public struct NETunnelProviderManagerClient: TunnelManagerClient, TunnelManagerSingleLoadClient {
    internal typealias ManagerLoader = @Sendable () async throws -> TunnelProviderManagerAdapting?

    private let managerLoader: ManagerLoader

    public init() {
        self.managerLoader = { try await Self.loadSystemSnirectManager() }
    }

    internal init(managerLoader: @escaping ManagerLoader) {
        self.managerLoader = managerLoader
    }

    public func currentStatus() async throws -> TunnelConnectionState? {
        guard let manager = try await loadSnirectManager() else {
            return nil
        }
        return TunnelConnectionState(vpnStatus: manager.connectionStatus)
    }

    public func startTunnel(settings: SnirectSettings) async throws -> TunnelConnectionState {
        guard let manager = try await loadSnirectManager() else {
            throw TunnelControlError.vpnNotConfigured
        }

        let existingState = TunnelConnectionState(vpnStatus: manager.connectionStatus)
        if existingState.isActive {
            return existingState
        }

        return try await startInactiveTunnel(on: manager, settings: settings)
    }

    public func stopTunnel() async throws -> TunnelConnectionState {
        guard let manager = try await loadSnirectManager() else {
            return .disconnected
        }

        return try await stopTunnel(on: manager)
    }

    internal func startTunnel(
        verifyTrust: @Sendable () throws -> Void,
        loadSettings: @Sendable () -> SnirectSettings
    ) async throws -> TunnelConnectionState {
        let manager = try await loadSnirectManager()
        return try await startLoadedManager(
            manager,
            verifyTrust: verifyTrust,
            loadSettings: loadSettings
        )
    }

    internal func toggleTunnel(
        verifyTrust: @Sendable () throws -> Void,
        loadSettings: @Sendable () -> SnirectSettings
    ) async throws -> TunnelConnectionState {
        let manager = try await loadSnirectManager()
        if let manager, TunnelConnectionState(vpnStatus: manager.connectionStatus).isActive {
            return try await stopTunnel(on: manager)
        }
        return try await startLoadedManager(
            manager,
            verifyTrust: verifyTrust,
            loadSettings: loadSettings
        )
    }

    private func startLoadedManager(
        _ manager: TunnelProviderManagerAdapting?,
        verifyTrust: @Sendable () throws -> Void,
        loadSettings: @Sendable () -> SnirectSettings
    ) async throws -> TunnelConnectionState {
        if let manager {
            let existingState = TunnelConnectionState(vpnStatus: manager.connectionStatus)
            if existingState.isActive {
                return existingState
            }
        }

        try verifyTrust()

        guard let manager else {
            throw TunnelControlError.vpnNotConfigured
        }

        let settings = loadSettings()
        return try await startInactiveTunnel(on: manager, settings: settings)
    }

    private func startInactiveTunnel(
        on manager: TunnelProviderManagerAdapting,
        settings: SnirectSettings
    ) async throws -> TunnelConnectionState {
        let onDemandRules = OnDemandRules.makeRules(for: settings)
        let shouldEnableOnDemand = settings.onDemandEnabled && !onDemandRules.isEmpty

        let enabledChanged = !manager.isEnabled
        let onDemandEnabledChanged = manager.isOnDemandEnabled != shouldEnableOnDemand
        let rulesChanged = !OnDemandRules.rulesEqual(manager.onDemandRules, onDemandRules)

        if enabledChanged || onDemandEnabledChanged || rulesChanged {
            if enabledChanged {
                manager.isEnabled = true
            }
            if rulesChanged {
                manager.onDemandRules = onDemandRules
            }
            if onDemandEnabledChanged {
                manager.isOnDemandEnabled = shouldEnableOnDemand
            }
            do {
                try await manager.saveToPreferences()
                try await manager.loadFromPreferences()
            } catch {
                throw TunnelControlError.loadFailed(error.localizedDescription)
            }
        }

        let options: [String: NSObject] = [
            "configJSON": settings.toConfigJSON() as NSString,
        ]
        do {
            try manager.startVPNTunnel(options: options)
        } catch {
            throw TunnelControlError.startFailed(error.localizedDescription)
        }

        let updated = TunnelConnectionState(vpnStatus: manager.connectionStatus)
        return updated == .disconnected ? .connecting : updated
    }

    private func stopTunnel(on manager: TunnelProviderManagerAdapting) async throws -> TunnelConnectionState {
        if manager.isOnDemandEnabled {
            // Suspend On Demand before stopping so iOS does not immediately restart the tunnel.
            manager.isOnDemandEnabled = false
            do {
                try await manager.saveToPreferences()
                try await manager.loadFromPreferences()
            } catch {
                throw TunnelControlError.loadFailed(error.localizedDescription)
            }
        }

        let existingState = TunnelConnectionState(vpnStatus: manager.connectionStatus)
        guard existingState.isActive else {
            return existingState
        }

        manager.stopVPNTunnel()
        let updated = TunnelConnectionState(vpnStatus: manager.connectionStatus)
        return updated == .connected ? .disconnecting : updated
    }

    private func loadSnirectManager() async throws -> TunnelProviderManagerAdapting? {
        do {
            return try await managerLoader()
        } catch let error as TunnelControlError {
            throw error
        } catch {
            throw TunnelControlError.loadFailed(error.localizedDescription)
        }
    }

    private static func loadSystemSnirectManager() async throws -> TunnelProviderManagerAdapting? {
        let managers: [NETunnelProviderManager]
        do {
            managers = try await NETunnelProviderManager.loadAllFromPreferences()
        } catch {
            throw TunnelControlError.loadFailed(error.localizedDescription)
        }

        guard let manager = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == SnirectConstants.tunnelBundleID
        }) else {
            return nil
        }

        return SystemTunnelProviderManagerAdapter(manager)
    }
}

/// Shared tunnel controller used by AppIntents and the iOS 18 Control Center widget.
/// Enforces Root CA trust verification before starting the tunnel and reloads Control Center
/// controls on state transitions.
public final class TunnelController: Sendable {
    public typealias CATrustEvaluator = @Sendable () -> CATrustStatus
    public typealias SettingsLoader = @Sendable () -> SnirectSettings
    public typealias ControlReloader = @Sendable () -> Void

    public static let shared = TunnelController()

    internal static let caTrustQueueSpecificKey = DispatchSpecificKey<Bool>()

    private static let caTrustQueue: DispatchQueue = {
        let queue = DispatchQueue(
            label: "\(SnirectConstants.appBundleID).ca-trust",
            qos: .userInitiated
        )
        queue.setSpecific(key: caTrustQueueSpecificKey, value: true)
        return queue
    }()

    private let client: TunnelManagerClient
    private let caTrustEvaluator: CATrustEvaluator
    private let settingsLoader: SettingsLoader
    private let controlReloader: ControlReloader

    public init(
        client: TunnelManagerClient = NETunnelProviderManagerClient(),
        caTrustEvaluator: @escaping CATrustEvaluator = { CATrustChecker.checkCurrentRootCA() },
        settingsLoader: @escaping SettingsLoader = { SnirectSettings.load() },
        controlReloader: @escaping ControlReloader = { TunnelControlReloader.reloadTunnelControl() }
    ) {
        self.client = client
        self.caTrustEvaluator = caTrustEvaluator
        self.settingsLoader = settingsLoader
        self.controlReloader = controlReloader
    }

    public func currentState() async -> TunnelConnectionState {
        do {
            return try await client.currentStatus() ?? .disconnected
        } catch {
            return .disconnected
        }
    }

    @discardableResult
    public func start() async throws -> TunnelConnectionState {
        defer { controlReloader() }

        if let singleLoadClient = client as? TunnelManagerSingleLoadClient {
            return try await singleLoadClient.startTunnel(
                verifyTrust: { [self] in try verifyCATrustBeforeStart() },
                loadSettings: settingsLoader
            )
        }

        if let existing = try await client.currentStatus(), existing.isActive {
            return existing
        }

        try await verifyCATrustBeforeStart()
        let settings = settingsLoader()
        return try await client.startTunnel(settings: settings)
    }

    @discardableResult
    public func stop() async throws -> TunnelConnectionState {
        defer { controlReloader() }
        return try await client.stopTunnel()
    }

    @discardableResult
    public func toggle() async throws -> TunnelConnectionState {
        if let singleLoadClient = client as? TunnelManagerSingleLoadClient {
            defer { controlReloader() }
            return try await singleLoadClient.toggleTunnel(
                verifyTrust: { [self] in try verifyCATrustBeforeStart() },
                loadSettings: settingsLoader
            )
        }

        let state = try await client.currentStatus() ?? .disconnected
        if state.isActive {
            return try await stop()
        } else {
            return try await start()
        }
    }

    @discardableResult
    public func setEnabled(_ enabled: Bool) async throws -> TunnelConnectionState {
        if enabled {
            return try await start()
        } else {
            return try await stop()
        }
    }

    private func verifyCATrustBeforeStart() async throws {
        let evaluator = caTrustEvaluator
        let trustStatus = await withCheckedContinuation { (continuation: CheckedContinuation<CATrustStatus, Never>) in
            Self.caTrustQueue.async {
                continuation.resume(returning: evaluator())
            }
        }
        switch trustStatus {
        case .trusted:
            return
        case .notGenerated:
            throw TunnelControlError.caNotGenerated
        case .untrusted, .unknown:
            throw TunnelControlError.caUntrusted
        }
    }
}
