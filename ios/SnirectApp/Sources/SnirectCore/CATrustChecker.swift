import Foundation
import Security

public enum CATrustStatus: Equatable, Sendable {
    case unknown
    case notGenerated
    case untrusted
    case trusted

    public func displayName(locale: Locale) -> String {
        switch self {
        case .unknown:
            return CoreL10n.string("caTrust.unknown", locale: locale)
        case .notGenerated:
            return CoreL10n.string("caTrust.notGenerated", locale: locale)
        case .untrusted:
            return CoreL10n.string("caTrust.untrusted", locale: locale)
        case .trusted:
            return CoreL10n.string("caTrust.trusted", locale: locale)
        }
    }

    public var canonicalValue: String {
        switch self {
        case .unknown:
            return "unknown"
        case .notGenerated:
            return "not_found"
        case .untrusted:
            return "untrusted"
        case .trusted:
            return "trusted"
        }
    }

    public var needsSetup: Bool {
        self == .untrusted || self == .notGenerated
    }
}

public enum CATrustChecker {
    private static let pemBeginMarker = "-----BEGIN CERTIFICATE-----"
    private static let pemEndMarker = "-----END CERTIFICATE-----"

    /// Reads the local Snirect Root CA PEM directly from the shared data directory and evaluates system trust.
    public static func checkCurrentRootCA() -> CATrustStatus {
        checkCurrentRootCA(in: SnirectCoreBridge.resolveSharedDataDir(createIfMissing: false))
    }

    /// Reads `ca.crt` directly from the specified directory and evaluates system trust without invoking Go.
    public static func checkCurrentRootCA(in directory: URL) -> CATrustStatus {
        let certURL = directory.appendingPathComponent(SnirectConstants.caCertFilename, isDirectory: false)
        guard let pem = try? String(contentsOf: certURL, encoding: .utf8), !pem.isEmpty else {
            return .notGenerated
        }
        return evaluate(pem: pem)
    }

    /// Evaluates whether the given PEM-encoded Root CA certificate is trusted by iOS.
    /// Returns `.trusted` only after the profile is installed and full trust is enabled in Certificate Trust Settings.
    public static func evaluate(pem: String) -> CATrustStatus {
        let trimmed = pem.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let derData = extractDER(fromPEM: trimmed) else {
            return .notGenerated
        }

        guard let certificate = SecCertificateCreateWithData(nil, derData as CFData) else {
            return .untrusted
        }

        var trust: SecTrust?
        let policy = SecPolicyCreateBasicX509()
        let status = SecTrustCreateWithCertificates([certificate] as CFArray, policy, &trust)
        guard status == errSecSuccess, let trust else {
            return .untrusted
        }

        var error: CFError?
        let isTrusted = SecTrustEvaluateWithError(trust, &error)
        return isTrusted ? .trusted : .untrusted
    }

    /// Extracts DER-encoded certificate bytes from a PEM certificate string.
    public static func extractDER(fromPEM pem: String) -> Data? {
        guard let beginRange = pem.range(of: pemBeginMarker),
              let endRange = pem.range(of: pemEndMarker, range: beginRange.upperBound..<pem.endIndex)
        else {
            return nil
        }

        let base64Body = pem[beginRange.upperBound..<endRange.lowerBound]
            .components(separatedBy: .whitespacesAndNewlines)
            .joined()
        guard !base64Body.isEmpty else {
            return nil
        }

        return Data(base64Encoded: base64Body)
    }
}
