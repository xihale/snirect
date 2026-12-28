import Foundation
@testable import SnirectCore
import XCTest

final class CATrustCheckerTests: XCTestCase {
    // Self-signed ECDSA P-256 Root CA test certificate (valid 2020-2050, untrusted by iOS).
    private static let testRootCAPEM = """
    -----BEGIN CERTIFICATE-----
    MIIBlTCCATugAwIBAgIBATAKBggqhkjOPQQDAjAxMRAwDgYDVQQKEwdTbmlyZWN0
    MR0wGwYDVQQDExRTbmlyZWN0IFRlc3QgUm9vdCBDQTAgFw0yMDAxMDEwMDAwMDBa
    GA8yMDUwMDEwMTAwMDAwMFowMTEQMA4GA1UEChMHU25pcmVjdDEdMBsGA1UEAxMU
    U25pcmVjdCBUZXN0IFJvb3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQt
    QONIrjv1zasSH8ajSQTbBwlWxFqFpyQkEc7NgXHxBpdMjBOt36ht5wy6+Lurmo0Y
    FYaPTTIV7we0lZFXJqrho0IwQDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0TAQH/BAUw
    AwEB/zAdBgNVHQ4EFgQUJwB/nd2RLK9Q4jGqndzzgfPM4JMwCgYIKoZIzj0EAwID
    SAAwRQIhANvFzo7MvpozuRHY07+gyYA9dfOQqqDXzNnC0C/srItpAiASAbECoDxq
    oLWhYJip9ZRcID0oH/LldnIIMU6zvfcPww==
    -----END CERTIFICATE-----
    """

    func testCheckCurrentRootCAReturnsNotGeneratedWhenAbsentWithoutCreatingFiles() {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent(
            "snirect-ca-trust-absent-\(UUID().uuidString)",
            isDirectory: true
        )
        defer { try? fm.removeItem(at: tempDir) }

        // Directory itself does not exist yet; check must not create the directory, ca.crt, or ca.key.
        let status = CATrustChecker.checkCurrentRootCA(in: tempDir)

        XCTAssertEqual(status, .notGenerated)
        XCTAssertFalse(fm.fileExists(atPath: tempDir.path))
        XCTAssertFalse(fm.fileExists(atPath: tempDir.appendingPathComponent("ca.crt").path))
        XCTAssertFalse(fm.fileExists(atPath: tempDir.appendingPathComponent("ca.key").path))
    }

    func testCheckCurrentRootCAReturnsNotGeneratedWhenCertFileIsEmpty() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent(
            "snirect-ca-trust-empty-\(UUID().uuidString)",
            isDirectory: true
        )
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let certURL = tempDir.appendingPathComponent(SnirectConstants.caCertFilename)
        try Data().write(to: certURL)

        let status = CATrustChecker.checkCurrentRootCA(in: tempDir)

        XCTAssertEqual(status, .notGenerated)
        XCTAssertFalse(fm.fileExists(atPath: tempDir.appendingPathComponent("ca.key").path))
    }

    func testCheckCurrentRootCAReadsCACertDirectlyWithoutCreatingOrReadingKey() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent(
            "snirect-ca-trust-valid-\(UUID().uuidString)",
            isDirectory: true
        )
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let certURL = tempDir.appendingPathComponent(SnirectConstants.caCertFilename)
        let keyURL = tempDir.appendingPathComponent("ca.key")
        try Data(Self.testRootCAPEM.utf8).write(to: certURL)

        let status = CATrustChecker.checkCurrentRootCA(in: tempDir)

        XCTAssertEqual(status, .untrusted)
        XCTAssertFalse(fm.fileExists(atPath: keyURL.path))
    }

    func testCheckCurrentRootCAUsesSharedDataDirWithoutGeneratingKeypair() throws {
        let fm = FileManager.default
        let sharedDir = SnirectCoreBridge.resolveSharedDataDir(createIfMissing: false)
        let certURL = sharedDir.appendingPathComponent(SnirectConstants.caCertFilename)
        let keyURL = sharedDir.appendingPathComponent("ca.key")

        let backupCert = try? Data(contentsOf: certURL)
        let backupKey = try? Data(contentsOf: keyURL)
        try? fm.removeItem(at: certURL)
        try? fm.removeItem(at: keyURL)
        defer {
            if let backupCert {
                try? fm.createDirectory(at: sharedDir, withIntermediateDirectories: true)
                try? backupCert.write(to: certURL)
            } else {
                try? fm.removeItem(at: certURL)
            }
            if let backupKey {
                try? fm.createDirectory(at: sharedDir, withIntermediateDirectories: true)
                try? backupKey.write(to: keyURL)
            } else {
                try? fm.removeItem(at: keyURL)
            }
        }

        let absentStatus = CATrustChecker.checkCurrentRootCA()
        XCTAssertEqual(absentStatus, .notGenerated)
        XCTAssertFalse(fm.fileExists(atPath: certURL.path))
        XCTAssertFalse(fm.fileExists(atPath: keyURL.path))

        try fm.createDirectory(at: sharedDir, withIntermediateDirectories: true)
        try Data(Self.testRootCAPEM.utf8).write(to: certURL)

        let presentStatus = CATrustChecker.checkCurrentRootCA()
        XCTAssertEqual(presentStatus, .untrusted)
        XCTAssertFalse(fm.fileExists(atPath: keyURL.path))
    }

    func testConfigureDataDirIfNeededCachesRepeatedPathAndReconfiguresOnChange() {
        SnirectCoreBridge.resetConfiguredDataDirCacheForTesting()
        defer { SnirectCoreBridge.resetConfiguredDataDirCacheForTesting() }

        let dir1 = URL(fileURLWithPath: "/tmp/snirect-cache-test-1", isDirectory: true)
        let dir2 = URL(fileURLWithPath: "/tmp/snirect-cache-test-2", isDirectory: true)

        var createCalls: [String] = []
        var setDirCalls: [String] = []

        let first = SnirectCoreBridge.configureDataDirIfNeeded(
            dir1,
            createDirectory: { createCalls.append($0.path) },
            setCoreDataDir: { setDirCalls.append($0) }
        )
        let second = SnirectCoreBridge.configureDataDirIfNeeded(
            dir1,
            createDirectory: { createCalls.append($0.path) },
            setCoreDataDir: { setDirCalls.append($0) }
        )
        let third = SnirectCoreBridge.configureDataDirIfNeeded(
            dir2,
            createDirectory: { createCalls.append($0.path) },
            setCoreDataDir: { setDirCalls.append($0) }
        )

        XCTAssertTrue(first)
        XCTAssertFalse(second)
        XCTAssertTrue(third)
        XCTAssertEqual(createCalls, [dir1.path, dir2.path])
        XCTAssertEqual(setDirCalls, [dir1.path, dir2.path])
    }
}
