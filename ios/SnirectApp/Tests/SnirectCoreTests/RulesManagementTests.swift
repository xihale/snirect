import Foundation
import XCTest
@testable import SnirectCore

final class RulesManagementTests: XCTestCase {
    // MARK: - Bridge Response JSON Encoding & Decoding

    func testRuleReloadResultDecodeSuccessAndError() throws {
        let successJSON = """
        {"ok":true,"match_domains":["custom.example.com","github.com"]}
        """
        let decoded = try JSONDecoder().decode(RuleReloadResult.self, from: Data(successJSON.utf8))
        XCTAssertTrue(decoded.ok)
        XCTAssertEqual(decoded.matchDomains, ["custom.example.com", "github.com"])
        XCTAssertNil(decoded.error)

        let reencoded = try JSONEncoder().encode(decoded)
        let roundTrip = try JSONDecoder().decode(RuleReloadResult.self, from: reencoded)
        XCTAssertEqual(roundTrip, decoded)

        let errorJSON = #"{"ok":false,"error":"invalid reload rules JSON"}"#
        let errDecoded = try JSONDecoder().decode(RuleReloadResult.self, from: Data(errorJSON.utf8))
        XCTAssertFalse(errDecoded.ok)
        XCTAssertNil(errDecoded.matchDomains)
        XCTAssertEqual(errDecoded.error, "invalid reload rules JSON")
    }

    func testRuleSyncResultDecodeSuccessAndError() throws {
        let successJSON = """
        {
          "ok": true,
          "source_url": "https://mirror.example.com/Cealing-Host.json",
          "hosts_count": 42,
          "alter_count": 88,
          "changed": true,
          "match_domains": ["example.com", "github.com"]
        }
        """
        let decoded = try JSONDecoder().decode(RuleSyncResult.self, from: Data(successJSON.utf8))
        XCTAssertTrue(decoded.ok)
        XCTAssertEqual(decoded.sourceURL, "https://mirror.example.com/Cealing-Host.json")
        XCTAssertEqual(decoded.hostsCount, 42)
        XCTAssertEqual(decoded.alterCount, 88)
        XCTAssertTrue(decoded.changed)
        XCTAssertEqual(decoded.matchDomains, ["example.com", "github.com"])
        XCTAssertNil(decoded.error)

        let reencoded = try JSONEncoder().encode(decoded)
        let roundTrip = try JSONDecoder().decode(RuleSyncResult.self, from: reencoded)
        XCTAssertEqual(roundTrip, decoded)

        let errorJSON = #"{"ok":false,"error":"all rule sources failed"}"#
        let errDecoded = try JSONDecoder().decode(RuleSyncResult.self, from: Data(errorJSON.utf8))
        XCTAssertFalse(errDecoded.ok)
        XCTAssertEqual(errDecoded.sourceURL, "")
        XCTAssertEqual(errDecoded.hostsCount, 0)
        XCTAssertEqual(errDecoded.alterCount, 0)
        XCTAssertFalse(errDecoded.changed)
        XCTAssertEqual(errDecoded.error, "all rule sources failed")
    }

    func testTunnelRuleIPCResponseRoundTrip() throws {
        let original = TunnelRuleIPCResponse(
            ok: true,
            error: nil,
            matchDomainsCount: 120,
            networkSettingsUpdated: true,
            requiresReconnect: false,
            sourceURL: "https://example.com/rules.json",
            hostsCount: 10,
            alterCount: 25,
            changed: true
        )
        let data = try JSONEncoder().encode(original)
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(obj["ok"] as? Bool, true)
        XCTAssertEqual(obj["match_domains_count"] as? Int, 120)
        XCTAssertEqual(obj["network_settings_updated"] as? Bool, true)
        XCTAssertEqual(obj["requires_reconnect"] as? Bool, false)
        XCTAssertEqual(obj["source_url"] as? String, "https://example.com/rules.json")
        XCTAssertEqual(obj["hosts_count"] as? Int, 10)
        XCTAssertEqual(obj["alter_count"] as? Int, 25)
        XCTAssertEqual(obj["changed"] as? Bool, true)

        let decoded = try JSONDecoder().decode(TunnelRuleIPCResponse.self, from: data)
        XCTAssertEqual(decoded, original)
    }

    // MARK: - SnirectSettings Persistence, Config JSON & Backup

    func testSnirectSettingsPersistsAndSerializesRuleFields() throws {
        let suiteName = "com.xihale.snirect.tests.rules.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let customJSON = try CustomRulesCodec.encodeForSettings(
            alterHostname: ["*.example.com": "cdn.example.com"],
            hosts: ["api.example.com": "10.20.30.40"]
        )
        let original = SnirectSettings(
            customRulesJSON: customJSON,
            excludeDomains: ["broken.example.com"],
            ruleUpdateURLs: ["https://mirror.example.com/Cealing-Host.json"]
        )

        original.save(to: defaults)
        let loaded = SnirectSettings.load(from: defaults)
        XCTAssertEqual(loaded, original)

        let configJSON = original.toConfigJSON()
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(configJSON.utf8)) as? [String: Any])
        XCTAssertEqual(obj["custom_rules_json"] as? String, customJSON)
        XCTAssertEqual(obj["exclude_domains"] as? [String], ["broken.example.com"])
        XCTAssertEqual(obj["rule_update_urls"] as? [String], ["https://mirror.example.com/Cealing-Host.json"])

        XCTAssertEqual(original.customRulesCount, 3)
        XCTAssertEqual(original.rulesSummary(locale: Locale(identifier: "en")), "3 custom")
        XCTAssertEqual(original.rulesSummary(locale: Locale(identifier: "zh-Hans")), "3 条自定义")
        XCTAssertEqual(SnirectSettings().rulesSummary(locale: Locale(identifier: "en")), "Built-in")
    }

    func testSettingsBackupRoundTripIncludesCustomRulesFields() throws {
        let customJSON = try CustomRulesCodec.encodeForSettings(
            alterHostname: ["example.org": ""],
            hosts: ["example.org": "1.2.3.4"]
        )
        let original = SnirectSettings(
            port: 8443,
            customRulesJSON: customJSON,
            excludeDomains: ["skip.example.org"],
            ruleUpdateURLs: ["https://rules.example.org/cealing.json"]
        )

        let backupData = try original.exportBackupData(exportedAt: Date(timeIntervalSince1970: 1_766_361_600))
        let preview = try SnirectSettings.previewBackup(from: backupData)
        XCTAssertEqual(preview.settings, original)
    }

    // MARK: - Validators

    func testRuleHostPatternValidation() {
        XCTAssertEqual(SettingsValidator.validateRuleHostPattern("  Example.COM. ").normalized, "example.com")
        XCTAssertEqual(SettingsValidator.validateRuleHostPattern("*.GitHub.com").normalized, "*.github.com")
        XCTAssertEqual(SettingsValidator.validateRuleHostPattern("*github.com").normalized, "*github.com")

        for bad in ["", "   ", "*", "*.", "https://example.com", "example.com/path", "example.com:443", "a.*.example.com", "bad host.com"] {
            XCTAssertFalse(SettingsValidator.validateRuleHostPattern(bad).isValid, "Expected '\(bad)' to be invalid")
        }
    }

    func testSNITargetAndHostTargetValidation() {
        XCTAssertEqual(SettingsValidator.validateSNITarget("").normalized, "")
        XCTAssertEqual(SettingsValidator.validateSNITarget("   ").normalized, "")
        XCTAssertEqual(SettingsValidator.validateSNITarget("CDN.Example.COM.").normalized, "cdn.example.com")
        XCTAssertFalse(SettingsValidator.validateSNITarget("*.example.com").isValid)
        XCTAssertFalse(SettingsValidator.validateSNITarget("https://example.com").isValid)

        XCTAssertEqual(SettingsValidator.validateHostTarget("104.18.0.1").normalized, "104.18.0.1")
        XCTAssertEqual(SettingsValidator.validateHostTarget("2001:DB8::1").normalized, "2001:db8::1")
        XCTAssertEqual(SettingsValidator.validateHostTarget("edge.example.com").normalized, "edge.example.com")
        XCTAssertFalse(SettingsValidator.validateHostTarget("").isValid)
        XCTAssertFalse(SettingsValidator.validateHostTarget("https://1.2.3.4").isValid)
        XCTAssertFalse(SettingsValidator.validateHostTarget("1.2.3.4:443").isValid)
        XCTAssertFalse(SettingsValidator.validateHostTarget("*.example.com").isValid)
    }

    func testRuleUpdateURLValidation() {
        XCTAssertTrue(SettingsValidator.validateRuleUpdateURL("https://raw.githubusercontent.com/SpaceTimee/Cealing-Host/main/Cealing-Host.json").isValid)
        XCTAssertTrue(SettingsValidator.validateRuleUpdateURL("http://127.0.0.1:8080/rules.json").isValid)
        XCTAssertFalse(SettingsValidator.validateRuleUpdateURL("").isValid)
        XCTAssertFalse(SettingsValidator.validateRuleUpdateURL("ftp://example.com/rules.json").isValid)
        XCTAssertFalse(SettingsValidator.validateRuleUpdateURL("https://bad host/rules.json").isValid)
    }

    // MARK: - CustomRulesCodec (Overlay & Cealing-Host)

    func testCustomRulesCodecParsesSnirectOverlayAndCealingHost() throws {
        let overlayJSON = """
        {
          "alter_hostname": {"*.Example.com": "cdn.example.com", "strip.example.com": ""},
          "hosts": {"api.example.com": "10.0.0.1"},
          "exclude": ["broken.example.com"]
        }
        """
        let overlayResult = try CustomRulesCodec.parseAndValidate(data: Data(overlayJSON.utf8))
        XCTAssertEqual(overlayResult.format, .snirectOverlay)
        XCTAssertEqual(overlayResult.overlay.alterHostname["*.example.com"], "cdn.example.com")
        XCTAssertEqual(overlayResult.overlay.alterHostname["strip.example.com"], "")
        XCTAssertEqual(overlayResult.overlay.hosts["api.example.com"], "10.0.0.1")
        XCTAssertEqual(overlayResult.overlay.exclude, ["broken.example.com"])

        let cealingJSON = """
        [
          [["#browser.only", "^disabled.test", "$*t.me", "ok.example.com"], "", "12.34.56.78"],
          [["v6only.example.com"], "sni.example.com", "2001:db8::1"],
          [["loopback.example.com"], "", "127.0.0.1"]
        ]
        """
        let cealingResult = try CustomRulesCodec.parseAndValidate(data: Data(cealingJSON.utf8))
        XCTAssertEqual(cealingResult.format, .cealingHost)
        XCTAssertNil(cealingResult.overlay.alterHostname["#browser.only"])
        XCTAssertNil(cealingResult.overlay.alterHostname["^disabled.test"])
        XCTAssertEqual(cealingResult.overlay.alterHostname["*.t.me"], "")
        XCTAssertEqual(cealingResult.overlay.alterHostname["t.me"], "")
        XCTAssertEqual(cealingResult.overlay.hosts["ok.example.com"], "12.34.56.78")
        // IPv6-only host dropped from hosts while keeping alter_hostname.
        XCTAssertEqual(cealingResult.overlay.alterHostname["v6only.example.com"], "sni.example.com")
        XCTAssertNil(cealingResult.overlay.hosts["v6only.example.com"])
        // Loopback host skipped from hosts while keeping alter_hostname.
        XCTAssertEqual(cealingResult.overlay.alterHostname["loopback.example.com"], "")
        XCTAssertNil(cealingResult.overlay.hosts["loopback.example.com"])
    }

    func testCustomRulesCodecRejectsOversizedAndMalformedPayloads() {
        let oversized = Data(repeating: UInt8(ascii: "a"), count: CustomRulesLimits.maxPayloadBytes + 1)
        XCTAssertThrowsError(try CustomRulesCodec.parseAndValidate(data: oversized)) { error in
            guard case CustomRulesError.payloadTooLarge = error else {
                return XCTFail("Expected payloadTooLarge, got \(error)")
            }
        }

        XCTAssertThrowsError(try CustomRulesCodec.parseAndValidate(data: Data("{invalid".utf8)))
        XCTAssertThrowsError(try CustomRulesCodec.parseAndValidate(data: Data("   ".utf8)))
        XCTAssertThrowsError(try CustomRulesCodec.parseAndValidate(data: Data(#"{"hosts":{"https://bad":"1.2.3.4"}}"#.utf8)))
    }
}
