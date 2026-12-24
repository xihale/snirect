import Foundation
import NetworkExtension
import SnirectCore
import os

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: SnirectConstants.tunnelBundleID, category: "PacketTunnel")
    private var defaultPathObservation: NSKeyValueObservation?

    deinit {
        defaultPathObservation?.invalidate()
        defaultPathObservation = nil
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

        let matchDomains = (result.matchDomains ?? [])
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !matchDomains.isEmpty else {
            let message = "SnirectStartProxy returned an empty matchDomains list"
            logger.error("\(message, privacy: .public); aborting tunnel start")
            _ = SnirectCoreBridge.stopProxy()
            completionHandler(makeError(code: 2, message: message))
            return
        }
        logger.info("Exported \(matchDomains.count) match domains for tunnel proxy")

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
        let exceptionList = tunnelSettings.proxyExceptionList
        proxySettings.exceptionList = exceptionList
        logger.info("Configured proxy exceptionList with \(exceptionList.count) entries (bypassLAN: \(tunnelSettings.bypassLAN))")
        settings.proxySettings = proxySettings
        settings.mtu = 1500

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error {
                self?.logger.error("setTunnelNetworkSettings failed: \(error.localizedDescription, privacy: .public)")
                _ = SnirectCoreBridge.stopProxy()
                completionHandler(error)
                return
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
        _ = SnirectCoreBridge.stopProxy()
        TunnelControlReloader.reloadTunnelControl()
        completionHandler()
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        logger.info("Snirect tunnel entering sleep; quiescing core")
        SnirectCoreBridge.onSleep()
        SnirectCoreBridge.flushLogs()
        completionHandler()
    }

    override func wake() {
        logger.info("Snirect tunnel waking; resetting core state")
        SnirectCoreBridge.onWake()
    }

    private func startObservingDefaultPath() {
        stopObservingDefaultPath()
        defaultPathObservation = observe(\.defaultPath, options: [.old, .new]) { [weak self] _, change in
            self?.handleDefaultPathChange(oldPath: change.oldValue ?? nil, newPath: change.newValue ?? nil)
        }
    }

    private func stopObservingDefaultPath() {
        defaultPathObservation?.invalidate()
        defaultPathObservation = nil
    }

    private func handleDefaultPathChange(oldPath: NWPath?, newPath: NWPath?) {
        if let oldPath, let newPath, newPath.isEqual(to: oldPath) {
            return
        }
        if oldPath == nil && newPath == nil {
            return
        }
        let status = newPath?.status.rawValue ?? -1
        logger.info("Default network path changed (status: \(status)); resetting core")
        SnirectCoreBridge.onNetworkChange()
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        let command = String(data: messageData, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        let response: String
        if command == "status" {
            response = SnirectCoreBridge.getStatusJSON()
        } else if command == "logs" {
            response = SnirectCoreBridge.getLogs(maxLines: 200)
        } else if command.hasPrefix("logs:") {
            let seqStr = String(command.dropFirst("logs:".count))
            if let afterSeq = UInt64(seqStr) {
                response = SnirectCoreBridge.getLogsSinceJSON(afterSeq: afterSeq, maxLines: 200)
            } else {
                response = "{\"error\":\"invalid log cursor\"}"
            }
        } else if command == "clearLogs" {
            SnirectCoreBridge.clearLogs()
            response = "{\"ok\":true}"
        } else {
            response = "{\"error\":\"unknown command\"}"
        }
        completionHandler?(Data(response.utf8))
    }

    private func makeError(code: Int, message: String) -> NSError {
        NSError(
            domain: SnirectConstants.tunnelBundleID,
            code: code,
            userInfo: [NSLocalizedDescriptionKey: message]
        )
    }
}
