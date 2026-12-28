import SnirectCoreGo
import Foundation
import os

public enum SnirectConstants {
    public static let appBundleID = "com.xihale.snirect"
    public static let tunnelBundleID = "com.xihale.snirect.tunnel"
    public static let widgetsBundleID = "com.xihale.snirect.widgets"
    public static let appGroupID = "group.com.xihale.snirect"
    public static let tunnelLogFilename = "tunnel.log"
    public static let caCertFilename = "ca.crt"
    public static let tunnelControlWidgetKind = "com.xihale.snirect.control.tunnel"
}

public struct StartProxyResult: Codable, Sendable {
    public let ok: Bool
    public let port: Int?
    public let addr: String?
    public let matchDomains: [String]?
    public let error: String?

    enum CodingKeys: String, CodingKey {
        case ok
        case port
        case addr
        case matchDomains = "match_domains"
        case error
    }

    public init(
        ok: Bool,
        port: Int? = nil,
        addr: String? = nil,
        matchDomains: [String]? = nil,
        error: String? = nil
    ) {
        self.ok = ok
        self.port = port
        self.addr = addr
        self.matchDomains = matchDomains
        self.error = error
    }
}

public struct StopResult: Codable, Sendable {
    public let ok: Bool
    public let error: String?
}

public struct CertServerResult: Codable, Sendable {
    public let ok: Bool
    public let url: String?
    public let error: String?
}

public struct UpdateCheckResult: Codable, Sendable {
    public let hasUpdate: Bool
    public let latestVersion: String
    public let releaseURL: String
    public let error: String

    enum CodingKeys: String, CodingKey {
        case hasUpdate = "has_update"
        case latestVersion = "latest_version"
        case releaseURL = "release_url"
        case error
    }

    public init(
        hasUpdate: Bool = false,
        latestVersion: String = "",
        releaseURL: String = "",
        error: String = ""
    ) {
        self.hasUpdate = hasUpdate
        self.latestVersion = latestVersion
        self.releaseURL = releaseURL
        self.error = error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        hasUpdate = try c.decodeIfPresent(Bool.self, forKey: .hasUpdate) ?? false
        latestVersion = try c.decodeIfPresent(String.self, forKey: .latestVersion) ?? ""
        releaseURL = try c.decodeIfPresent(String.self, forKey: .releaseURL) ?? ""
        error = try c.decodeIfPresent(String.self, forKey: .error) ?? ""
    }
}

public struct ProxyStatus: Codable, Equatable, Sendable {
    public let running: Bool
    public let port: Int
    public let addr: String
    public let uptimeSec: Int64
    public let startedAtUnix: Int64
    public let lastError: String

    enum CodingKeys: String, CodingKey {
        case running
        case port
        case addr
        case uptimeSec = "uptime_sec"
        case startedAtUnix = "started_at_unix"
        case lastError = "last_error"
    }

    public init(
        running: Bool = false,
        port: Int = 0,
        addr: String = "",
        uptimeSec: Int64 = 0,
        startedAtUnix: Int64 = 0,
        lastError: String = ""
    ) {
        self.running = running
        self.port = port
        self.addr = addr
        self.uptimeSec = uptimeSec
        self.startedAtUnix = startedAtUnix
        self.lastError = lastError
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        running = try c.decode(Bool.self, forKey: .running)
        port = try c.decode(Int.self, forKey: .port)
        addr = try c.decode(String.self, forKey: .addr)
        uptimeSec = try c.decodeIfPresent(Int64.self, forKey: .uptimeSec) ?? 0
        startedAtUnix = try c.decodeIfPresent(Int64.self, forKey: .startedAtUnix) ?? 0
        lastError = try c.decodeIfPresent(String.self, forKey: .lastError) ?? ""
    }

    public var startedAt: Date? {
        startedAtUnix > 0 ? Date(timeIntervalSince1970: TimeInterval(startedAtUnix)) : nil
    }

    public static func == (lhs: ProxyStatus, rhs: ProxyStatus) -> Bool {
        lhs.running == rhs.running
            && lhs.port == rhs.port
            && lhs.addr == rhs.addr
            && lhs.startedAtUnix == rhs.startedAtUnix
            && lhs.lastError == rhs.lastError
    }
}

public struct LogDelta: Codable, Equatable, Sendable {
    public let nextSeq: UInt64
    public let generation: UInt64
    public let reset: Bool
    public let lines: [String]

    enum CodingKeys: String, CodingKey {
        case nextSeq = "next_seq"
        case generation
        case reset
        case lines
    }

    public init(
        nextSeq: UInt64 = 0,
        generation: UInt64 = 0,
        reset: Bool = false,
        lines: [String] = []
    ) {
        self.nextSeq = nextSeq
        self.generation = generation
        self.reset = reset
        self.lines = lines
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        nextSeq = try c.decode(UInt64.self, forKey: .nextSeq)
        generation = try c.decode(UInt64.self, forKey: .generation)
        reset = try c.decodeIfPresent(Bool.self, forKey: .reset) ?? false
        lines = try c.decodeIfPresent([String].self, forKey: .lines) ?? []
    }
}

public struct DNSProbeResult: Codable, Sendable, Identifiable {
    public var id: String { upstream }
    public let upstream: String
    public let scheme: String
    public let ok: Bool
    public let durationMs: Int64
    public let addresses: [String]
    public let category: String
    public let error: String
    public let hint: String

    enum CodingKeys: String, CodingKey {
        case upstream, scheme, ok, addresses, category, error, hint
        case durationMs = "duration_ms"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        upstream = try c.decodeIfPresent(String.self, forKey: .upstream) ?? ""
        scheme = try c.decodeIfPresent(String.self, forKey: .scheme) ?? ""
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        durationMs = try c.decodeIfPresent(Int64.self, forKey: .durationMs) ?? 0
        addresses = try c.decodeIfPresent([String].self, forKey: .addresses) ?? []
        category = try c.decodeIfPresent(String.self, forKey: .category) ?? ""
        error = try c.decodeIfPresent(String.self, forKey: .error) ?? ""
        hint = try c.decodeIfPresent(String.self, forKey: .hint) ?? ""
    }
}

public struct DNSProbeSummary: Codable, Sendable {
    public let probeHost: String
    public let ok: Bool
    public let results: [DNSProbeResult]
    public let error: String

    enum CodingKeys: String, CodingKey {
        case probeHost = "probe_host"
        case ok, results, error
    }

    public init(probeHost: String = "", ok: Bool = false, results: [DNSProbeResult] = [], error: String = "") {
        self.probeHost = probeHost
        self.ok = ok
        self.results = results
        self.error = error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        probeHost = try c.decodeIfPresent(String.self, forKey: .probeHost) ?? ""
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        results = try c.decodeIfPresent([DNSProbeResult].self, forKey: .results) ?? []
        error = try c.decodeIfPresent(String.self, forKey: .error) ?? ""
    }
}

public struct DiagnosticStageResult: Codable, Sendable, Identifiable {
    public var id: String { name }
    public let name: String
    public let ok: Bool
    public let skipped: Bool
    public let durationMs: Int64
    public let category: String
    public let detail: String
    public let error: String
    public let hint: String

    enum CodingKeys: String, CodingKey {
        case name, ok, skipped, category, detail, error, hint
        case durationMs = "duration_ms"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        skipped = try c.decodeIfPresent(Bool.self, forKey: .skipped) ?? false
        durationMs = try c.decodeIfPresent(Int64.self, forKey: .durationMs) ?? 0
        category = try c.decodeIfPresent(String.self, forKey: .category) ?? ""
        detail = try c.decodeIfPresent(String.self, forKey: .detail) ?? ""
        error = try c.decodeIfPresent(String.self, forKey: .error) ?? ""
        hint = try c.decodeIfPresent(String.self, forKey: .hint) ?? ""
    }
}

public struct HostTestResult: Codable, Sendable {
    public let host: String
    public let port: String
    public let ok: Bool
    public let sniAction: String
    public let effectiveSNI: String
    public let certPolicy: String
    public let resolvedIP: String
    public let dnsSource: String
    public let tlsVersion: String
    public let alpn: String
    public let totalDurationMs: Int64
    public let stages: [DiagnosticStageResult]
    public let error: String

    enum CodingKeys: String, CodingKey {
        case host, port, ok, alpn, stages, error
        case sniAction = "sni_action"
        case effectiveSNI = "effective_sni"
        case certPolicy = "cert_policy"
        case resolvedIP = "resolved_ip"
        case dnsSource = "dns_source"
        case tlsVersion = "tls_version"
        case totalDurationMs = "total_duration_ms"
    }

    public init(
        host: String = "",
        port: String = "443",
        ok: Bool = false,
        stages: [DiagnosticStageResult] = [],
        error: String = ""
    ) {
        self.host = host
        self.port = port
        self.ok = ok
        self.sniAction = ""
        self.effectiveSNI = ""
        self.certPolicy = ""
        self.resolvedIP = ""
        self.dnsSource = ""
        self.tlsVersion = ""
        self.alpn = ""
        self.totalDurationMs = 0
        self.stages = stages
        self.error = error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        host = try c.decodeIfPresent(String.self, forKey: .host) ?? ""
        port = try c.decodeIfPresent(String.self, forKey: .port) ?? "443"
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        sniAction = try c.decodeIfPresent(String.self, forKey: .sniAction) ?? ""
        effectiveSNI = try c.decodeIfPresent(String.self, forKey: .effectiveSNI) ?? ""
        certPolicy = try c.decodeIfPresent(String.self, forKey: .certPolicy) ?? ""
        resolvedIP = try c.decodeIfPresent(String.self, forKey: .resolvedIP) ?? ""
        dnsSource = try c.decodeIfPresent(String.self, forKey: .dnsSource) ?? ""
        tlsVersion = try c.decodeIfPresent(String.self, forKey: .tlsVersion) ?? ""
        alpn = try c.decodeIfPresent(String.self, forKey: .alpn) ?? ""
        totalDurationMs = try c.decodeIfPresent(Int64.self, forKey: .totalDurationMs) ?? 0
        stages = try c.decodeIfPresent([DiagnosticStageResult].self, forKey: .stages) ?? []
        error = try c.decodeIfPresent(String.self, forKey: .error) ?? ""
    }
}

public struct DiagnosticExportOptions: Codable, Equatable, Sendable {
    public let serviceStatus: String?
    public let recentLogs: [String]?

    enum CodingKeys: String, CodingKey {
        case serviceStatus = "service_status"
        case recentLogs = "recent_logs"
    }

    public init(serviceStatus: String? = nil, recentLogs: [String]? = nil) {
        self.serviceStatus = serviceStatus
        self.recentLogs = recentLogs
    }
}

public struct DiagnosticExportResult: Codable, Sendable {
    public let ok: Bool
    public let text: String
    public let error: String

    public init(ok: Bool = false, text: String = "", error: String = "") {
        self.ok = ok
        self.text = text
        self.error = error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        text = try c.decodeIfPresent(String.self, forKey: .text) ?? ""
        error = try c.decodeIfPresent(String.self, forKey: .error) ?? ""
    }
}

public struct RuleReloadResult: Codable, Equatable, Sendable {
    public let ok: Bool
    public let matchDomains: [String]?
    public let error: String?

    enum CodingKeys: String, CodingKey {
        case ok
        case matchDomains = "match_domains"
        case error
    }

    public init(
        ok: Bool,
        matchDomains: [String]? = nil,
        error: String? = nil
    ) {
        self.ok = ok
        self.matchDomains = matchDomains
        self.error = error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        matchDomains = try c.decodeIfPresent([String].self, forKey: .matchDomains)
        error = try c.decodeIfPresent(String.self, forKey: .error)
    }
}

public struct RuleSyncResult: Codable, Equatable, Sendable {
    public let ok: Bool
    public let sourceURL: String
    public let hostsCount: Int
    public let alterCount: Int
    public let changed: Bool
    public let matchDomains: [String]?
    public let error: String?

    enum CodingKeys: String, CodingKey {
        case ok
        case sourceURL = "source_url"
        case hostsCount = "hosts_count"
        case alterCount = "alter_count"
        case changed
        case matchDomains = "match_domains"
        case error
    }

    public init(
        ok: Bool,
        sourceURL: String = "",
        hostsCount: Int = 0,
        alterCount: Int = 0,
        changed: Bool = false,
        matchDomains: [String]? = nil,
        error: String? = nil
    ) {
        self.ok = ok
        self.sourceURL = sourceURL
        self.hostsCount = hostsCount
        self.alterCount = alterCount
        self.changed = changed
        self.matchDomains = matchDomains
        self.error = error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        sourceURL = try c.decodeIfPresent(String.self, forKey: .sourceURL) ?? ""
        hostsCount = try c.decodeIfPresent(Int.self, forKey: .hostsCount) ?? 0
        alterCount = try c.decodeIfPresent(Int.self, forKey: .alterCount) ?? 0
        changed = try c.decodeIfPresent(Bool.self, forKey: .changed) ?? false
        matchDomains = try c.decodeIfPresent([String].self, forKey: .matchDomains)
        error = try c.decodeIfPresent(String.self, forKey: .error)
    }
}

public struct TunnelRuleIPCResponse: Codable, Equatable, Sendable {
    public let ok: Bool
    public let error: String?
    public let matchDomainsCount: Int?
    public let networkSettingsUpdated: Bool
    public let requiresReconnect: Bool
    public let sourceURL: String?
    public let hostsCount: Int?
    public let alterCount: Int?
    public let changed: Bool?

    enum CodingKeys: String, CodingKey {
        case ok
        case error
        case matchDomainsCount = "match_domains_count"
        case networkSettingsUpdated = "network_settings_updated"
        case requiresReconnect = "requires_reconnect"
        case sourceURL = "source_url"
        case hostsCount = "hosts_count"
        case alterCount = "alter_count"
        case changed
    }

    public init(
        ok: Bool,
        error: String? = nil,
        matchDomainsCount: Int? = nil,
        networkSettingsUpdated: Bool = false,
        requiresReconnect: Bool = false,
        sourceURL: String? = nil,
        hostsCount: Int? = nil,
        alterCount: Int? = nil,
        changed: Bool? = nil
    ) {
        self.ok = ok
        self.error = error
        self.matchDomainsCount = matchDomainsCount
        self.networkSettingsUpdated = networkSettingsUpdated
        self.requiresReconnect = requiresReconnect
        self.sourceURL = sourceURL
        self.hostsCount = hostsCount
        self.alterCount = alterCount
        self.changed = changed
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        error = try c.decodeIfPresent(String.self, forKey: .error)
        matchDomainsCount = try c.decodeIfPresent(Int.self, forKey: .matchDomainsCount)
        networkSettingsUpdated = try c.decodeIfPresent(Bool.self, forKey: .networkSettingsUpdated) ?? false
        requiresReconnect = try c.decodeIfPresent(Bool.self, forKey: .requiresReconnect) ?? false
        sourceURL = try c.decodeIfPresent(String.self, forKey: .sourceURL)
        hostsCount = try c.decodeIfPresent(Int.self, forKey: .hostsCount)
        alterCount = try c.decodeIfPresent(Int.self, forKey: .alterCount)
        changed = try c.decodeIfPresent(Bool.self, forKey: .changed)
    }
}

public enum SnirectCoreBridge {
    private static let logger = Logger(subsystem: SnirectConstants.appBundleID, category: "CoreBridge")
    private static let dataDirLock = NSLock()
    private static var lastConfiguredDataDir: String?

    /// Resolves the shared App Group container directory, falling back to a temporary directory if unavailable.
    public static func resolveSharedDataDir(createIfMissing: Bool = false) -> URL {
        let fm = FileManager.default
        let dir: URL
        if let container = fm.containerURL(forSecurityApplicationGroupIdentifier: SnirectConstants.appGroupID) {
            dir = container.appendingPathComponent("snirect", isDirectory: true)
        } else {
            let fallback = fm.temporaryDirectory.appendingPathComponent("snirect", isDirectory: true)
            logger.warning("App Group container \(SnirectConstants.appGroupID, privacy: .public) unavailable; falling back to \(fallback.path, privacy: .public)")
            dir = fallback
        }
        if createIfMissing {
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        }
        return dir
    }

    /// Configures the Go core data directory using the shared App Group container.
    @discardableResult
    public static func configureSharedDataDir() -> URL {
        let dir = resolveSharedDataDir(createIfMissing: false)
        configureDataDirIfNeeded(dir)
        return dir
    }

    @discardableResult
    internal static func configureDataDirIfNeeded(
        _ dir: URL,
        createDirectory: (URL) -> Void = { url in
            try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        },
        setCoreDataDir: (String) -> Void = { path in
            withMutableCString(path) { cPath in
                SnirectSetDataDir(cPath)
            }
        }
    ) -> Bool {
        let normalizedPath = dir.path.trimmingCharacters(in: .whitespacesAndNewlines)
        return dataDirLock.withLock {
            guard lastConfiguredDataDir != normalizedPath else {
                return false
            }
            createDirectory(dir)
            setCoreDataDir(normalizedPath)
            lastConfiguredDataDir = normalizedPath
            return true
        }
    }

    internal static func resetConfiguredDataDirCacheForTesting() {
        dataDirLock.withLock {
            lastConfiguredDataDir = nil
        }
    }

    public static func setDataDir(_ path: String) {
        let normalizedPath = path.trimmingCharacters(in: .whitespacesAndNewlines)
        dataDirLock.withLock {
            guard lastConfiguredDataDir != normalizedPath else {
                return
            }
            withMutableCString(normalizedPath) { cPath in
                SnirectSetDataDir(cPath)
            }
            lastConfiguredDataDir = normalizedPath
        }
    }

    public static func startProxy(configJSON: String = "{}") -> StartProxyResult {
        let raw = withMutableCString(configJSON) { cJSON in
            takeCString(SnirectStartProxy(cJSON))
        }
        return decode(StartProxyResult.self, from: raw)
            ?? StartProxyResult(ok: false, port: nil, addr: nil, matchDomains: nil, error: "Invalid core response: \(raw)")
    }

    public static func stopProxy() -> StopResult {
        let raw = takeCString(SnirectStopProxy())
        return decode(StopResult.self, from: raw)
            ?? StopResult(ok: false, error: "Invalid core response: \(raw)")
    }

    public static func onSleep() {
        SnirectOnSleep()
    }

    public static func onWake() {
        SnirectOnWake()
    }

    public static func onNetworkChange() {
        SnirectOnNetworkChange()
    }

    public static func getCACertPEM() -> String {
        takeCString(SnirectGetCACertPEM())
    }

    public static func getStatusJSON() -> String {
        takeCString(SnirectGetStatus())
    }

    public static func getLogs(maxLines: Int = 200) -> String {
        takeCString(SnirectGetLogs(Int32(maxLines)))
    }

    public static func getLogsSinceJSON(afterSeq: UInt64, maxLines: Int = 200) -> String {
        takeCString(SnirectGetLogsSince(afterSeq, Int32(maxLines)))
    }

    public static func clearLogs() {
        SnirectClearLogs()
    }

    public static func flushLogs() {
        SnirectFlushLogs()
    }

    public static func checkUpdate(currentVersion: String) -> UpdateCheckResult {
        let raw = withMutableCString(currentVersion) { cVersion in
            takeCString(SnirectCheckUpdate(cVersion))
        }
        return decode(UpdateCheckResult.self, from: raw)
            ?? UpdateCheckResult(error: raw.isEmpty ? CoreL10n.string("update.error.checkFailed") : raw)
    }

    public static func startCertServer() -> CertServerResult {
        let raw = takeCString(SnirectStartCertServer())
        return decode(CertServerResult.self, from: raw)
            ?? CertServerResult(ok: false, url: nil, error: "Invalid core response: \(raw)")
    }

    public static func stopCertServer() -> StopResult {
        let raw = takeCString(SnirectStopCertServer())
        return decode(StopResult.self, from: raw)
            ?? StopResult(ok: false, error: "Invalid core response: \(raw)")
    }

    public static func probeDNS(configJSON: String) -> DNSProbeSummary {
        let raw = withMutableCString(configJSON) { cJSON in
            takeCString(SnirectProbeDNS(cJSON))
        }
        return decode(DNSProbeSummary.self, from: raw)
            ?? DNSProbeSummary(ok: false, error: raw.isEmpty ? CoreL10n.string("dns.probe.failed") : raw)
    }

    public static func testHost(_ host: String, configJSON: String) -> HostTestResult {
        let raw = withMutableCString(host) { cHost in
            withMutableCString(configJSON) { cJSON in
                takeCString(SnirectTestHost(cHost, cJSON))
            }
        }
        return decodeHostTestResult(from: raw, host: host)
    }

    public static func decodeHostTestResult(from raw: String, host: String) -> HostTestResult {
        if let decoded = decode(HostTestResult.self, from: raw) {
            return decoded
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let message = trimmed.isEmpty
            ? CoreL10n.string("diagnostics.host.decodeFailed")
            : "Invalid core response: \(trimmed)"
        return HostTestResult(host: host, ok: false, error: message)
    }

    public static func exportDiagnostics(
        configJSON: String,
        caTrustStatus: String,
        appVersion: String,
        serviceStatus: String? = nil,
        recentLogs: [String]? = nil
    ) -> DiagnosticExportResult {
        let optionsJSON: String
        if serviceStatus == nil && recentLogs == nil {
            optionsJSON = ""
        } else {
            let options = DiagnosticExportOptions(
                serviceStatus: serviceStatus,
                recentLogs: recentLogs
            )
            if let data = try? JSONEncoder().encode(options),
               let encoded = String(data: data, encoding: .utf8)
            {
                optionsJSON = encoded
            } else {
                optionsJSON = ""
            }
        }

        let raw = withMutableCString(configJSON) { cJSON in
            withMutableCString(caTrustStatus) { cTrust in
                withMutableCString(appVersion) { cVersion in
                    withMutableCString(optionsJSON) { cOptions in
                        takeCString(SnirectExportDiagnostics(cJSON, cTrust, cVersion, cOptions))
                    }
                }
            }
        }
        return decode(DiagnosticExportResult.self, from: raw)
            ?? DiagnosticExportResult(ok: false, error: raw.isEmpty ? CoreL10n.string("diagnostics.export.failed") : raw)
    }

    public static func reloadRules(configJSON: String = "{}") -> RuleReloadResult {
        let raw = withMutableCString(configJSON) { cJSON in
            takeCString(SnirectReloadRules(cJSON))
        }
        return decode(RuleReloadResult.self, from: raw)
            ?? RuleReloadResult(ok: false, error: "Invalid core response: \(raw)")
    }

    public static func syncRules(urls: [String] = []) -> RuleSyncResult {
        let urlsJSON: String
        if urls.isEmpty {
            urlsJSON = ""
        } else if let data = try? JSONEncoder().encode(urls),
                  let encoded = String(data: data, encoding: .utf8)
        {
            urlsJSON = encoded
        } else {
            urlsJSON = ""
        }
        return syncRules(urlsJSON: urlsJSON)
    }

    public static func syncRules(urlsJSON: String) -> RuleSyncResult {
        let raw = withMutableCString(urlsJSON) { cURLs in
            takeCString(SnirectSyncRules(cURLs))
        }
        return decode(RuleSyncResult.self, from: raw)
            ?? RuleSyncResult(ok: false, error: "Invalid core response: \(raw)")
    }

    public static func resetUpstreamRules() -> RuleReloadResult {
        let raw = takeCString(SnirectResetUpstreamRules())
        return decode(RuleReloadResult.self, from: raw)
            ?? RuleReloadResult(ok: false, error: "Invalid core response: \(raw)")
    }

    /// Reads the last `maxLines` lines from the shared `<dataDir>/tunnel.log` fallback file.
    public static func readFallbackTunnelLog(maxLines: Int = 200) -> String {
        let logURL = resolveSharedDataDir().appendingPathComponent(SnirectConstants.tunnelLogFilename)
        guard let content = try? String(contentsOf: logURL, encoding: .utf8), !content.isEmpty else {
            return ""
        }
        let lines = content.split(separator: "\n", omittingEmptySubsequences: false)
        if lines.count <= maxLines {
            return content
        }
        return lines.suffix(maxLines).joined(separator: "\n")
    }

    // MARK: - Helpers

    /// Passes a mutable C string buffer so calls compile regardless of whether cgo emits `char*` or `const char*`.
    private static func withMutableCString<T>(_ string: String, _ body: (UnsafeMutablePointer<CChar>) -> T) -> T {
        var bytes = Array(string.utf8CString)
        return bytes.withUnsafeMutableBufferPointer { buffer in
            body(buffer.baseAddress!)
        }
    }

    private static func takeCString(_ ptr: UnsafeMutablePointer<CChar>?) -> String {
        guard let ptr else { return "" }
        defer { SnirectFreeString(ptr) }
        return String(cString: ptr)
    }

    private static func decode<T: Decodable>(_ type: T.Type, from json: String) -> T? {
        guard let data = json.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(type, from: data)
    }
}
