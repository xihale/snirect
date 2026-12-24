import Foundation
import XCTest
@testable import SnirectCore

final class SettingsBackupTests: XCTestCase {
    func testExportAndImportRoundTrip() throws {
        let original = SnirectSettings(
            nameservers: ["https://dns.alidns.com/dns-query", "tls://223.5.5.5"],
            bootstrapDNS: ["tls://223.5.5.5", "1.1.1.1"],
            checkHostname: CheckHostnameMode.strict.rawValue,
            ipv6: true,
            logLevel: CoreLogLevel.debug.rawValue,
            port: 8443,
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Home Wi-Fi", "Office-5G"]
        )

        let data = try original.exportBackupData(exportedAt: Date(timeIntervalSince1970: 1_766_361_600))
        let jsonString = try XCTUnwrap(String(data: data, encoding: .utf8))

        XCTAssertTrue(jsonString.contains("\"schema_version\" : 1") || jsonString.contains("\"schema_version\":1"))
        XCTAssertTrue(jsonString.contains("\"on_demand_enabled\""))
        XCTAssertTrue(jsonString.contains("\"on_demand_interface\""))
        XCTAssertTrue(jsonString.contains("\"on_demand_ssid_mode\""))
        XCTAssertTrue(jsonString.contains("\"on_demand_ssids\""))
        XCTAssertFalse(jsonString.contains("ca.key"))
        XCTAssertFalse(jsonString.contains("snirect.log"))

        let preview = try SnirectSettings.previewBackup(from: data)
        XCTAssertEqual(preview.schemaVersion, 1)
        XCTAssertEqual(preview.sourcePlatform, "ios")
        XCTAssertEqual(preview.settings, original)
    }

    func testImportLegacySchemaV1WithoutOnDemandKeysPreservesBaseOnDemandSettings() throws {
        let legacyBackup = """
        {
          "schema_version": 1,
          "platform": "ios",
          "ios": {
            "port": 8080
          }
        }
        """
        let base = SnirectSettings(
            port: 7890,
            onDemandEnabled: true,
            onDemandInterface: .cellularOnly,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: ["Office"]
        )

        let preview = try SnirectSettings.previewBackup(from: Data(legacyBackup.utf8), mergingInto: base)
        XCTAssertEqual(preview.settings.port, 8080)
        XCTAssertTrue(preview.settings.onDemandEnabled)
        XCTAssertEqual(preview.settings.onDemandInterface, .cellularOnly)
        XCTAssertEqual(preview.settings.onDemandSSIDMode, .onlySpecific)
        XCTAssertEqual(preview.settings.onDemandSSIDs, ["Office"])
    }

    func testImportAndroidBackupRestoresSharedFieldsAndIgnoresAndroidBlock() throws {
        let androidBackup = """
        {
          "schema_version": 1,
          "platform": "android",
          "exported_at": "2026-12-22T00:00:00Z",
          "unknown_root": true,
          "shared": {
            "nameservers": ["https://cloudflare-dns.com/dns-query", "tls://1.1.1.1"],
            "bootstrap_dns": ["1.1.1.1"],
            "log_level": "WARN",
            "ipv6": true,
            "check_hostname": "off",
            "unknown_shared_key": "ignored"
          },
          "android": {
            "mtu": 1420,
            "filter_mode": 1,
            "whitelist_packages": ["com.android.chrome"]
          }
        }
        """
        let base = SnirectSettings(port: 7890)
        let data = Data(androidBackup.utf8)

        let preview = try SnirectSettings.previewBackup(from: data, mergingInto: base)
        XCTAssertEqual(preview.sourcePlatform, "android")
        XCTAssertEqual(preview.settings.nameservers, ["https://cloudflare-dns.com/dns-query", "tls://1.1.1.1"])
        XCTAssertEqual(preview.settings.bootstrapDNS, ["1.1.1.1"])
        XCTAssertEqual(preview.settings.coreLogLevel, .warn)
        XCTAssertTrue(preview.settings.ipv6)
        XCTAssertEqual(preview.settings.checkHostnameMode, .off)
        // Port is not in Android backup, so base iOS port is preserved.
        XCTAssertEqual(preview.settings.port, 7890)
    }

    func testImportMapsBooleanCheckHostnameFromLegacyOrHandEditedJson() throws {
        let enabledJSON = #"{"schema_version": 1, "shared": {"check_hostname": true}}"#
        let disabledJSON = #"{"schema_version": 1, "shared": {"check_hostname": false}}"#

        let enabled = try SnirectSettings.importBackup(from: Data(enabledJSON.utf8))
        let disabled = try SnirectSettings.importBackup(from: Data(disabledJSON.utf8))

        XCTAssertEqual(enabled.checkHostnameMode, .loose)
        XCTAssertEqual(disabled.checkHostnameMode, .off)
    }

    func testImportRejectsMalformedAndUnsupportedBackups() {
        let cases: [(String, String)] = [
            ("", "empty"),
            ("not json", "malformed json"),
            ("{}", "missing schema_version"),
            (#"{"schema_version": 2, "shared": {"ipv6": true}}"#, "future schema_version"),
            (#"{"schema_version": 0, "shared": {"ipv6": true}}"#, "zero schema_version"),
            (#"{"schema_version": 1}"#, "no settings"),
            (#"{"schema_version": 1, "shared": {"nameservers": ["http://bad.example"]}}"#, "invalid DNS"),
            (#"{"schema_version": 1, "shared": {"nameservers": ["tls://1.1.1.1", "TLS://1.1.1.1"]}}"#, "duplicate DNS"),
            (#"{"schema_version": 1, "shared": {"bootstrap_dns": ["bad host"]}}"#, "invalid bootstrap DNS"),
            (#"{"schema_version": 1, "shared": {"log_level": "trace"}}"#, "invalid log_level"),
            (#"{"schema_version": 1, "shared": {"check_hostname": "maybe"}}"#, "invalid check_hostname"),
            (#"{"schema_version": 1, "ios": {"port": 70000}}"#, "port out of range"),
            (#"{"schema_version": 1, "ios": {"port": -1}}"#, "negative port"),
            (#"{"schema_version": 1, "ios": {"on_demand_interface": "ethernet"}}"#, "invalid on_demand_interface"),
            (#"{"schema_version": 1, "ios": {"on_demand_ssid_mode": "blocklist"}}"#, "invalid on_demand_ssid_mode"),
            (#"{"schema_version": 1, "ios": {"on_demand_ssids": ["   "]}}"#, "empty on_demand_ssids entry"),
            (#"{"schema_version": 1, "ios": {"on_demand_ssids": ["Home", "Home"]}}"#, "duplicate on_demand_ssids"),
            (#"{"schema_version": 1, "ios": {"on_demand_ssids": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}}"#, "oversized on_demand_ssids"),
            (#"{"schema_version": 1, "ios": {"on_demand_ssids": ["Bad\tSSID"]}}"#, "control char in on_demand_ssids"),
        ]

        for (payload, label) in cases {
            XCTAssertThrowsError(
                try SnirectSettings.importBackup(from: Data(payload.utf8)),
                "Expected validation error for \(label)"
            )
        }
    }

    func testImportRejectsOversizedPayload() {
        let padding = String(repeating: "a", count: SettingsBackupLimits.maxBackupBytes + 16)
        let payload = #"{"schema_version":1,"shared":{"ipv6":true},"pad":"\#(padding)"}"#
        XCTAssertThrowsError(try SnirectSettings.importBackup(from: Data(payload.utf8))) { error in
            guard case SettingsBackupError.fileTooLarge = error else {
                return XCTFail("Expected .fileTooLarge, got \(error)")
            }
        }
    }

    func testResetToDefaultsRestoresAndPersistsFactoryDefaults() throws {
        let suiteName = "com.xihale.snirect.tests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let customized = SnirectSettings(
            nameservers: ["https://cloudflare-dns.com/dns-query"],
            bootstrapDNS: ["1.1.1.1"],
            checkHostname: CheckHostnameMode.off.rawValue,
            ipv6: true,
            logLevel: CoreLogLevel.error.rawValue,
            port: 9090
        )
        customized.save(to: defaults)
        XCTAssertEqual(SnirectSettings.load(from: defaults), customized)

        let reset = SnirectSettings.resetToDefaults(in: defaults)
        XCTAssertEqual(reset, SnirectSettings())
        XCTAssertEqual(SnirectSettings.load(from: defaults), SnirectSettings())
    }
}
