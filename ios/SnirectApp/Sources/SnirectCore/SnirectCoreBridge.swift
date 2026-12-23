import SnirectCoreGo
import Foundation
import os

public enum SnirectConstants {
    public static let appBundleID = "com.xihale.snirect"
    public static let tunnelBundleID = "com.xihale.snirect.tunnel"
    public static let appGroupID = "group.com.xihale.snirect"
    public static let tunnelLogFilename = "tunnel.log"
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

public struct ProxyStatus: Codable, Sendable {
    public let running: Bool
    public let port: Int
    public let addr: String
    public let uptimeSec: Int64
    public let lastError: String

    enum CodingKeys: String, CodingKey {
        case running
        case port
        case addr
        case uptimeSec = "uptime_sec"
        case lastError = "last_error"
    }

    public init(
        running: Bool = false,
        port: Int = 0,
        addr: String = "",
        uptimeSec: Int64 = 0,
        lastError: String = ""
    ) {
        self.running = running
        self.port = port
        self.addr = addr
        self.uptimeSec = uptimeSec
        self.lastError = lastError
    }
}

public enum SnirectCoreBridge {
    private static let logger = Logger(subsystem: SnirectConstants.appBundleID, category: "CoreBridge")

    /// Resolves the shared App Group container directory, falling back to a temporary directory if unavailable.
    public static func resolveSharedDataDir() -> URL {
        let fm = FileManager.default
        if let container = fm.containerURL(forSecurityApplicationGroupIdentifier: SnirectConstants.appGroupID) {
            let dir = container.appendingPathComponent("snirect", isDirectory: true)
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
            return dir
        }

        let fallback = fm.temporaryDirectory.appendingPathComponent("snirect", isDirectory: true)
        logger.warning("App Group container \(SnirectConstants.appGroupID, privacy: .public) unavailable; falling back to \(fallback.path, privacy: .public)")
        try? fm.createDirectory(at: fallback, withIntermediateDirectories: true)
        return fallback
    }

    /// Configures the Go core data directory using the shared App Group container.
    @discardableResult
    public static func configureSharedDataDir() -> URL {
        let dir = resolveSharedDataDir()
        setDataDir(dir.path)
        return dir
    }

    public static func setDataDir(_ path: String) {
        withMutableCString(path) { cPath in
            SnirectSetDataDir(cPath)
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

    public static func getCACertPEM() -> String {
        takeCString(SnirectGetCACertPEM())
    }

    public static func getMobileConfig() -> String {
        takeCString(SnirectGetMobileConfig())
    }

    public static func getStatusJSON() -> String {
        takeCString(SnirectGetStatus())
    }

    public static func getStatus() -> ProxyStatus {
        let raw = getStatusJSON()
        return decode(ProxyStatus.self, from: raw)
            ?? ProxyStatus(running: false, port: 0, addr: "", uptimeSec: 0, lastError: raw)
    }

    public static func getLogs(maxLines: Int = 200) -> String {
        takeCString(SnirectGetLogs(Int32(maxLines)))
    }

    public static func clearLogs() {
        SnirectClearLogs()
    }

    public static func checkUpdate(currentVersion: String) -> UpdateCheckResult {
        let raw = withMutableCString(currentVersion) { cVersion in
            takeCString(SnirectCheckUpdate(cVersion))
        }
        return decode(UpdateCheckResult.self, from: raw)
            ?? UpdateCheckResult(error: raw.isEmpty ? "检查更新失败" : raw)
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
