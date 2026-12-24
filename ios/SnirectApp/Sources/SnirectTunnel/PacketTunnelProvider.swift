import Foundation
import NetworkExtension
import SnirectCore
import os

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: SnirectConstants.tunnelBundleID, category: "PacketTunnel")
    private let settingsUpdateQueue = DispatchQueue(label: "com.xihale.snirect.tunnel.settingsUpdate")
    private let pathChangeQueue = DispatchQueue(label: "com.xihale.snirect.tunnel.defaultPath")
    private var defaultPathObservation: NSKeyValueObservation?
    private var pathChangeCoalescer = DefaultPathChangeCoalescer<NWPath>(areEqual: { $0.isEqual(to: $1) })
    private var pendingPathChangeWorkItem: DispatchWorkItem?
    private var isObservingDefaultPath = false
    private var activeProxyPort: Int = 0
    private var activeExceptionList: [String] = []
    private var activeMatchDomains: [String] = []

    deinit {
        defaultPathObservation?.invalidate()
        defaultPathObservation = nil
        pendingPathChangeWorkItem?.cancel()
        pendingPathChangeWorkItem = nil
    }

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let dataDir = SnirectCoreBridge.configureSharedDataDir()
        logger.info("Starting Snirect tunnel (dataDir: \(dataDir.path, privacy: .public))")

        let passedConfig = (options?["configJSON"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let tunnelSettings: SnirectSettings
        let configJSON: String
        if let passedConfig, !passedConfig.isEmpty, passedConfig != "{}" {
            configJSON = passedConfig
            if let data = passedConfig.data(using: .utf8),
               let decoded = try? JSONDecoder().decode(SnirectSettings.self, from: data)
            {
                tunnelSettings = decoded
            } else {
                tunnelSettings = SnirectSettings.load()
            }
        } else {
            tunnelSettings = SnirectSettings.load()
            configJSON = tunnelSettings.toConfigJSON()
        }
        let result = SnirectCoreBridge.startProxy(configJSON: configJSON)
        guard result.ok, let port = result.port, port > 0 else {
            let message = result.error ?? "SnirectStartProxy failed without an error message"
            logger.error("Failed to start proxy: \(message, privacy: .public)")
            completionHandler(makeError(code: 1, message: message))
            return
        }

        let matchDomains = normalizeMatchDomains(result.matchDomains ?? [])
        guard !matchDomains.isEmpty else {
            let message = "SnirectStartProxy returned an empty matchDomains list"
            logger.error("\(message, privacy: .public); aborting tunnel start")
            _ = SnirectCoreBridge.stopProxy()
            completionHandler(makeError(code: 2, message: message))
            return
        }
        logger.info("Exported \(matchDomains.count) match domains for tunnel proxy")

        let exceptionList = tunnelSettings.proxyExceptionList
        logger.info("Configured proxy exceptionList with \(exceptionList.count) entries (bypassLAN: \(tunnelSettings.bypassLAN))")
        let settings = buildTunnelNetworkSettings(
            port: port,
            matchDomains: matchDomains,
            exceptionList: exceptionList
        )

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error {
                self?.logger.error("setTunnelNetworkSettings failed: \(error.localizedDescription, privacy: .public)")
                _ = SnirectCoreBridge.stopProxy()
                completionHandler(error)
                return
            }
            self?.settingsUpdateQueue.async {
                self?.activeProxyPort = port
                self?.activeExceptionList = exceptionList
                self?.activeMatchDomains = matchDomains
            }
            self?.startObservingDefaultPath()
            self?.logger.info("Snirect tunnel started on 127.0.0.1:\(port) with \(matchDomains.count) match domains")
            TunnelControlReloader.reloadTunnelControl()
            completionHandler(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("Stopping Snirect tunnel (reason: \(reason.rawValue))")
        stopObservingDefaultPath()
        settingsUpdateQueue.sync {
            activeProxyPort = 0
            activeExceptionList = []
            activeMatchDomains = []
        }
        _ = SnirectCoreBridge.stopProxy()
        TunnelControlReloader.reloadTunnelControl()
        completionHandler()
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        logger.info("Snirect tunnel entering sleep; quiescing core")
        pathChangeQueue.sync {
            _ = pathChangeCoalescer.recordSleep()
            cancelPendingPathChangeLocked()
        }
        SnirectCoreBridge.onSleep()
        SnirectCoreBridge.flushLogs()
        completionHandler()
    }

    override func wake() {
        logger.info("Snirect tunnel waking; resetting core state")
        let currentPath = defaultPath
        pathChangeQueue.sync {
            let now = ProcessInfo.processInfo.systemUptime
            _ = pathChangeCoalescer.recordWake(
                now: now,
                currentPath: currentPath,
                isSatisfied: currentPath?.status == .satisfied
            )
            cancelPendingPathChangeLocked()
        }
        SnirectCoreBridge.onWake()
    }

    private func startObservingDefaultPath() {
        stopObservingDefaultPath()
        let initialPath = defaultPath
        pathChangeQueue.sync {
            isObservingDefaultPath = true
            pathChangeCoalescer.seedInitialPath(
                initialPath,
                isSatisfied: initialPath?.status == .satisfied
            )
        }
        defaultPathObservation = observe(\.defaultPath, options: [.old, .new]) { [weak self] _, change in
            self?.handleDefaultPathChange(oldPath: change.oldValue ?? nil, newPath: change.newValue ?? nil)
        }
    }

    private func stopObservingDefaultPath() {
        defaultPathObservation?.invalidate()
        defaultPathObservation = nil
        pathChangeQueue.sync {
            isObservingDefaultPath = false
            cancelPendingPathChangeLocked()
            pathChangeCoalescer.reset()
        }
    }

    private func handleDefaultPathChange(oldPath _: NWPath?, newPath: NWPath?) {
        pathChangeQueue.async { [weak self] in
            guard let self, self.isObservingDefaultPath else { return }
            let now = ProcessInfo.processInfo.systemUptime
            let isSatisfied = newPath?.status == .satisfied
            let decision = self.pathChangeCoalescer.handlePathUpdate(
                newPath,
                isSatisfied: isSatisfied,
                now: now
            )
            switch decision {
            case .ignore:
                break
            case .cancelPending:
                self.cancelPendingPathChangeLocked()
            case let .scheduleReset(delay, generation):
                self.schedulePendingPathChangeLocked(
                    delay: delay,
                    generation: generation,
                    statusRawValue: newPath?.status.rawValue ?? -1
                )
            }
        }
    }

    /// Must be called on `pathChangeQueue`.
    private func schedulePendingPathChangeLocked(
        delay: TimeInterval,
        generation: UInt64,
        statusRawValue: Int
    ) {
        cancelPendingPathChangeLocked()
        let workItem = DispatchWorkItem { [weak self] in
            guard let self, self.isObservingDefaultPath else { return }
            let now = ProcessInfo.processInfo.systemUptime
            guard self.pathChangeCoalescer.confirmPendingReset(generation: generation, now: now) else {
                return
            }
            self.pendingPathChangeWorkItem = nil
            self.logger.info("Default network path stabilized on new path (status: \(statusRawValue)); resetting core")
            SnirectCoreBridge.onNetworkChange()
        }
        pendingPathChangeWorkItem = workItem
        pathChangeQueue.asyncAfter(deadline: .now() + delay, execute: workItem)
    }

    /// Must be called on `pathChangeQueue`.
    private func cancelPendingPathChangeLocked() {
        pendingPathChangeWorkItem?.cancel()
        pendingPathChangeWorkItem = nil
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        let command = String(data: messageData, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        if command == "status" {
            completionHandler?(Data(SnirectCoreBridge.getStatusJSON().utf8))
            return
        }
        if command == "logs" {
            completionHandler?(Data(SnirectCoreBridge.getLogs(maxLines: 200).utf8))
            return
        }
        if command.hasPrefix("logs:") {
            let seqStr = String(command.dropFirst("logs:".count))
            let response: String
            if let afterSeq = UInt64(seqStr) {
                response = SnirectCoreBridge.getLogsSinceJSON(afterSeq: afterSeq, maxLines: 200)
            } else {
                response = "{\"error\":\"invalid log cursor\"}"
            }
            completionHandler?(Data(response.utf8))
            return
        }
        if command == "clearLogs" {
            SnirectCoreBridge.clearLogs()
            completionHandler?(Data("{\"ok\":true}".utf8))
            return
        }

        if command == "reloadRules" || command.hasPrefix("reloadRules:") {
            let rawPayload = command.hasPrefix("reloadRules:")
                ? String(command.dropFirst("reloadRules:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                : ""
            handleReloadRulesMessage(payloadJSON: rawPayload, completionHandler: completionHandler)
            return
        }

        if command == "syncRules" || command.hasPrefix("syncRules:") {
            let rawPayload = command.hasPrefix("syncRules:")
                ? String(command.dropFirst("syncRules:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                : ""
            handleSyncRulesMessage(urlsJSON: rawPayload, completionHandler: completionHandler)
            return
        }

        if command == "resetUpstreamRules" {
            handleResetUpstreamRulesMessage(completionHandler: completionHandler)
            return
        }

        completionHandler?(Data("{\"error\":\"unknown command\"}".utf8))
    }

    // MARK: - Live Rule Reload IPC

    private func handleReloadRulesMessage(
        payloadJSON: String,
        completionHandler: ((Data?) -> Void)?
    ) {
        settingsUpdateQueue.async { [weak self] in
            guard let self else {
                completionHandler?(nil)
                return
            }
            let effectivePayload = payloadJSON.isEmpty
                ? SnirectSettings.load().ruleReloadConfigJSON()
                : payloadJSON
            let result = SnirectCoreBridge.reloadRules(configJSON: effectivePayload)
            guard result.ok else {
                let ipc = TunnelRuleIPCResponse(
                    ok: false,
                    error: result.error ?? "SnirectReloadRules failed",
                    networkSettingsUpdated: false,
                    requiresReconnect: false
                )
                completionHandler?(self.encodeIPCResponse(ipc))
                return
            }

            let updateResult = self.applyUpdatedMatchDomainsLocked(result.matchDomains ?? [])
            switch updateResult {
            case let .success((updated, count)):
                let ipc = TunnelRuleIPCResponse(
                    ok: true,
                    matchDomainsCount: count,
                    networkSettingsUpdated: updated,
                    requiresReconnect: false
                )
                completionHandler?(self.encodeIPCResponse(ipc))
            case let .failure(error):
                let ipc = TunnelRuleIPCResponse(
                    ok: false,
                    error: error.localizedDescription,
                    matchDomainsCount: result.matchDomains?.count,
                    networkSettingsUpdated: false,
                    requiresReconnect: true
                )
                completionHandler?(self.encodeIPCResponse(ipc))
            }
        }
    }

    private func handleSyncRulesMessage(
        urlsJSON: String,
        completionHandler: ((Data?) -> Void)?
    ) {
        settingsUpdateQueue.async { [weak self] in
            guard let self else {
                completionHandler?(nil)
                return
            }
            let result = SnirectCoreBridge.syncRules(urlsJSON: urlsJSON)
            guard result.ok else {
                let ipc = TunnelRuleIPCResponse(
                    ok: false,
                    error: result.error ?? "SnirectSyncRules failed",
                    networkSettingsUpdated: false,
                    requiresReconnect: false
                )
                completionHandler?(self.encodeIPCResponse(ipc))
                return
            }

            let updateResult = self.applyUpdatedMatchDomainsLocked(result.matchDomains ?? [])
            switch updateResult {
            case let .success((updated, count)):
                let ipc = TunnelRuleIPCResponse(
                    ok: true,
                    matchDomainsCount: count,
                    networkSettingsUpdated: updated,
                    requiresReconnect: false,
                    sourceURL: result.sourceURL,
                    hostsCount: result.hostsCount,
                    alterCount: result.alterCount,
                    changed: result.changed
                )
                completionHandler?(self.encodeIPCResponse(ipc))
            case let .failure(error):
                let ipc = TunnelRuleIPCResponse(
                    ok: false,
                    error: error.localizedDescription,
                    matchDomainsCount: result.matchDomains?.count,
                    networkSettingsUpdated: false,
                    requiresReconnect: true,
                    sourceURL: result.sourceURL,
                    hostsCount: result.hostsCount,
                    alterCount: result.alterCount,
                    changed: result.changed
                )
                completionHandler?(self.encodeIPCResponse(ipc))
            }
        }
    }

    private func handleResetUpstreamRulesMessage(
        completionHandler: ((Data?) -> Void)?
    ) {
        settingsUpdateQueue.async { [weak self] in
            guard let self else {
                completionHandler?(nil)
                return
            }
            let result = SnirectCoreBridge.resetUpstreamRules()
            guard result.ok else {
                let ipc = TunnelRuleIPCResponse(
                    ok: false,
                    error: result.error ?? "SnirectResetUpstreamRules failed",
                    networkSettingsUpdated: false,
                    requiresReconnect: false
                )
                completionHandler?(self.encodeIPCResponse(ipc))
                return
            }

            let updateResult = self.applyUpdatedMatchDomainsLocked(result.matchDomains ?? [])
            switch updateResult {
            case let .success((updated, count)):
                let ipc = TunnelRuleIPCResponse(
                    ok: true,
                    matchDomainsCount: count,
                    networkSettingsUpdated: updated,
                    requiresReconnect: false
                )
                completionHandler?(self.encodeIPCResponse(ipc))
            case let .failure(error):
                let ipc = TunnelRuleIPCResponse(
                    ok: false,
                    error: error.localizedDescription,
                    matchDomainsCount: result.matchDomains?.count,
                    networkSettingsUpdated: false,
                    requiresReconnect: true
                )
                completionHandler?(self.encodeIPCResponse(ipc))
            }
        }
    }

    /// Must be called on `settingsUpdateQueue`. Serializes `setTunnelNetworkSettings` updates and
    /// rejects empty domain lists so the tunnel never enters an unroutable state.
    private func applyUpdatedMatchDomainsLocked(_ rawDomains: [String]) -> Result<(updated: Bool, count: Int), Error> {
        let normalized = normalizeMatchDomains(rawDomains)
        guard !normalized.isEmpty else {
            let message = "Refusing to apply empty matchDomains list"
            logger.error("\(message, privacy: .public)")
            return .failure(makeError(code: 3, message: message))
        }
        guard activeProxyPort > 0 else {
            let message = "Tunnel proxy port is unavailable for live network settings refresh"
            logger.error("\(message, privacy: .public)")
            return .failure(makeError(code: 4, message: message))
        }
        if normalized == activeMatchDomains {
            logger.info("matchDomains unchanged (\(normalized.count) entries); skipping setTunnelNetworkSettings")
            return .success((updated: false, count: normalized.count))
        }

        let settings = buildTunnelNetworkSettings(
            port: activeProxyPort,
            matchDomains: normalized,
            exceptionList: activeExceptionList
        )

        let semaphore = DispatchSemaphore(value: 0)
        var applyError: Error?
        setTunnelNetworkSettings(settings) { error in
            applyError = error
            semaphore.signal()
        }
        semaphore.wait()

        if let applyError {
            logger.error("Live setTunnelNetworkSettings failed: \(applyError.localizedDescription, privacy: .public)")
            return .failure(applyError)
        }

        activeMatchDomains = normalized
        logger.info("Updated live NEProxySettings.matchDomains to \(normalized.count) entries")
        return .success((updated: true, count: normalized.count))
    }

    private func buildTunnelNetworkSettings(
        port: Int,
        matchDomains: [String],
        exceptionList: [String]
    ) -> NEPacketTunnelNetworkSettings {
        // Use a non-loopback RFC 2544 benchmarking IP for tunnelRemoteAddress so iOS
        // does not bind the extension's outbound route to lo0.
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "198.18.0.2")

        // Dummy /32 route only — deliberately NO default route so Go upstreams go directly over the physical interface.
        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [
            NEIPv4Route(destinationAddress: "198.18.0.1", subnetMask: "255.255.255.255"),
        ]
        settings.ipv4Settings = ipv4

        let proxySettings = NEProxySettings()
        proxySettings.httpEnabled = true
        proxySettings.httpServer = NEProxyServer(address: "127.0.0.1", port: port)
        proxySettings.httpsEnabled = true
        proxySettings.httpsServer = NEProxyServer(address: "127.0.0.1", port: port)
        proxySettings.matchDomains = matchDomains
        proxySettings.excludeSimpleHostnames = true
        proxySettings.exceptionList = exceptionList
        settings.proxySettings = proxySettings
        settings.mtu = 1500
        return settings
    }

    private func normalizeMatchDomains(_ rawDomains: [String]) -> [String] {
        rawDomains
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private func encodeIPCResponse(_ response: TunnelRuleIPCResponse) -> Data {
        (try? JSONEncoder().encode(response)) ?? Data("{\"ok\":false,\"error\":\"encode failed\"}".utf8)
    }

    private func makeError(code: Int, message: String) -> NSError {
        NSError(
            domain: SnirectConstants.tunnelBundleID,
            code: code,
            userInfo: [NSLocalizedDescriptionKey: message]
        )
    }
}
