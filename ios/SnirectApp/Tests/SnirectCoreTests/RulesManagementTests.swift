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

    func testApplyImportReplaceAllClearsExcludeDomainsWhenImportHasNone() throws {
        let existingJSON = try CustomRulesCodec.encodeForSettings(
            alterHostname: ["old.example.com": "old-sni.example.com"],
            hosts: ["old.example.com": "10.0.0.1"]
        )
        let existingExcludes = ["keep-me.example.com", "another.example.com"]
        let importedOverlay = CustomRulesOverlay(
            alterHostname: ["new.example.com": ""],
            hosts: ["new.example.com": "10.0.0.2"],
            exclude: []
        )

        let applied = try CustomRulesCodec.applyImport(
            existingCustomRulesJSON: existingJSON,
            existingExcludeDomains: existingExcludes,
            imported: importedOverlay,
            mode: .replaceAll
        )

        XCTAssertEqual(applied.overlay.alterHostname, ["new.example.com": ""])
        XCTAssertEqual(applied.overlay.hosts, ["new.example.com": "10.0.0.2"])
        XCTAssertTrue(applied.excludeDomains.isEmpty)
        XCTAssertEqual(
            CustomRulesCodec.decodeStoredOverlay(applied.customRulesJSON),
            CustomRulesOverlay(
                alterHostname: ["new.example.com": ""],
                hosts: ["new.example.com": "10.0.0.2"],
                exclude: []
            )
        )
    }

    func testApplyImportMergePreservesAndDeduplicatesExistingRules() throws {
        let existingJSON = try CustomRulesCodec.encodeForSettings(
            alterHostname: [
                "keep.example.com": "keep-sni.example.com",
                "override.example.com": "old-sni.example.com",
            ],
            hosts: [
                "keep.example.com": "10.0.0.1",
                "override.example.com": "10.0.0.2",
            ]
        )
        let existingExcludes = ["existing.example.com"]

        // Merging an import with zero excluded domains keeps existing excluded domains.
        let noExcludeImport = CustomRulesOverlay(
            alterHostname: [
                "override.example.com": "new-sni.example.com",
                "added.example.com": "",
            ],
            hosts: [
                "override.example.com": "10.0.0.99",
                "added.example.com": "10.0.0.3",
            ],
            exclude: []
        )
        let mergedWithoutExclude = try CustomRulesCodec.applyImport(
            existingCustomRulesJSON: existingJSON,
            existingExcludeDomains: existingExcludes,
            imported: noExcludeImport,
            mode: .merge
        )
        XCTAssertEqual(
            mergedWithoutExclude.overlay.alterHostname,
            [
                "keep.example.com": "keep-sni.example.com",
                "override.example.com": "new-sni.example.com",
                "added.example.com": "",
            ]
        )
        XCTAssertEqual(
            mergedWithoutExclude.overlay.hosts,
            [
                "keep.example.com": "10.0.0.1",
                "override.example.com": "10.0.0.99",
                "added.example.com": "10.0.0.3",
            ]
        )
        XCTAssertEqual(mergedWithoutExclude.excludeDomains, ["existing.example.com"])

        // Merging an import with overlapping and new excluded domains appends deduplicated entries.
        let withExcludeImport = CustomRulesOverlay(
            alterHostname: [:],
            hosts: [:],
            exclude: ["EXISTING.example.com", "new-skip.example.com", "new-skip.example.com"]
        )
        let mergedWithExclude = try CustomRulesCodec.applyImport(
            existingCustomRulesJSON: mergedWithoutExclude.customRulesJSON,
            existingExcludeDomains: mergedWithoutExclude.excludeDomains,
            imported: withExcludeImport,
            mode: .merge
        )
        XCTAssertEqual(mergedWithExclude.excludeDomains, ["existing.example.com", "new-skip.example.com"])
    }

    func testValidationAndParsingErrorsAreLocalizedWithoutRawKeys() {
        let enLocale = Locale(identifier: "en")
        let zhLocale = Locale(identifier: "zh-Hans")
        let forbiddenKeys = ["alter_hostname", "hosts", "exclude", "Cealing-Host"]

        func assertLocalizedInvalidEntry(
            _ block: (Locale) throws -> Void,
            expectedENSubstring: String,
            expectedZHSubstring: String,
            file: StaticString = #filePath,
            line: UInt = #line
        ) {
            var enMessage = ""
            var zhMessage = ""

            XCTAssertThrowsError(try block(enLocale), file: file, line: line) { error in
                guard case let CustomRulesError.invalidEntry(detail) = error else {
                    return XCTFail("Expected CustomRulesError.invalidEntry, got \(error)", file: file, line: line)
                }
                enMessage = detail
            }
            XCTAssertThrowsError(try block(zhLocale), file: file, line: line) { error in
                guard case let CustomRulesError.invalidEntry(detail) = error else {
                    return XCTFail("Expected CustomRulesError.invalidEntry, got \(error)", file: file, line: line)
                }
                zhMessage = detail
            }

            XCTAssertTrue(enMessage.contains(expectedENSubstring), "EN message '\(enMessage)' missing '\(expectedENSubstring)'", file: file, line: line)
            XCTAssertTrue(zhMessage.contains(expectedZHSubstring), "ZH message '\(zhMessage)' missing '\(expectedZHSubstring)'", file: file, line: line)
            XCTAssertNotEqual(enMessage, zhMessage, "Expected distinct EN and ZH messages", file: file, line: line)

            for forbidden in forbiddenKeys {
                XCTAssertFalse(enMessage.contains(forbidden), "EN message '\(enMessage)' leaked raw key '\(forbidden)'", file: file, line: line)
                XCTAssertFalse(zhMessage.contains(forbidden), "ZH message '\(zhMessage)' leaked raw key '\(forbidden)'", file: file, line: line)
            }
        }

        // validateOverlay paths
        assertLocalizedInvalidEntry(
            { try CustomRulesCodec.validateOverlay(CustomRulesOverlay(alterHostname: ["https://bad": ""]), locale: $0) },
            expectedENSubstring: "SNI override",
            expectedZHSubstring: "SNI 覆写"
        )
        assertLocalizedInvalidEntry(
            { try CustomRulesCodec.validateOverlay(CustomRulesOverlay(alterHostname: ["ok.example.com": "*.bad"]), locale: $0) },
            expectedENSubstring: "SNI override",
            expectedZHSubstring: "SNI 覆写"
        )
        assertLocalizedInvalidEntry(
            { try CustomRulesCodec.validateOverlay(CustomRulesOverlay(hosts: ["https://bad": "1.2.3.4"]), locale: $0) },
            expectedENSubstring: "Host mapping",
            expectedZHSubstring: "主机映射"
        )
        assertLocalizedInvalidEntry(
            { try CustomRulesCodec.validateOverlay(CustomRulesOverlay(hosts: ["ok.example.com": "1.2.3.4:443"]), locale: $0) },
            expectedENSubstring: "Host mapping",
            expectedZHSubstring: "主机映射"
        )
        assertLocalizedInvalidEntry(
            { try CustomRulesCodec.validateOverlay(CustomRulesOverlay(exclude: ["https://bad"]), locale: $0) },
            expectedENSubstring: "Excluded domain",
            expectedZHSubstring: "排除域名"
        )

        // parseOverlayJSON paths
        assertLocalizedInvalidEntry(
            { _ = try CustomRulesCodec.parseAndValidate(data: Data(#"{"alter_hostname":{"https://bad":""}}"#.utf8), locale: $0) },
            expectedENSubstring: "SNI override",
            expectedZHSubstring: "SNI 覆写"
        )
        assertLocalizedInvalidEntry(
            { _ = try CustomRulesCodec.parseAndValidate(data: Data(#"{"alter_hostname":{"ok.example.com":"*.bad"}}"#.utf8), locale: $0) },
            expectedENSubstring: "SNI override",
            expectedZHSubstring: "SNI 覆写"
        )
        assertLocalizedInvalidEntry(
            { _ = try CustomRulesCodec.parseAndValidate(data: Data(#"{"hosts":{"https://bad":"1.2.3.4"}}"#.utf8), locale: $0) },
            expectedENSubstring: "Host mapping",
            expectedZHSubstring: "主机映射"
        )
        assertLocalizedInvalidEntry(
            { _ = try CustomRulesCodec.parseAndValidate(data: Data(#"{"hosts":{"ok.example.com":"1.2.3.4:443"}}"#.utf8), locale: $0) },
            expectedENSubstring: "Host mapping",
            expectedZHSubstring: "主机映射"
        )
        assertLocalizedInvalidEntry(
            { _ = try CustomRulesCodec.parseAndValidate(data: Data(#"{"exclude":["https://bad"]}"#.utf8), locale: $0) },
            expectedENSubstring: "Excluded domain",
            expectedZHSubstring: "排除域名"
        )

        // parseCealingHostJSON paths
        assertLocalizedInvalidEntry(
            { _ = try CustomRulesCodec.parseAndValidate(data: Data(#"[[["example.com"], ""]]"#.utf8), locale: $0) },
            expectedENSubstring: "Rule entry #1",
            expectedZHSubstring: "第 1 条规则"
        )
        assertLocalizedInvalidEntry(
            { _ = try CustomRulesCodec.parseAndValidate(data: Data(#"[["example.com", "", "1.2.3.4"]]"#.utf8), locale: $0) },
            expectedENSubstring: "Rule entry #1",
            expectedZHSubstring: "第 1 条规则"
        )
        assertLocalizedInvalidEntry(
            { _ = try CustomRulesCodec.parseAndValidate(data: Data(#"[[["example.com"], 123, "1.2.3.4"]]"#.utf8), locale: $0) },
            expectedENSubstring: "Rule entry #1",
            expectedZHSubstring: "第 1 条规则"
        )
        assertLocalizedInvalidEntry(
            { _ = try CustomRulesCodec.parseAndValidate(data: Data(#"[[["example.com"], "*.bad", "1.2.3.4"]]"#.utf8), locale: $0) },
            expectedENSubstring: "Rule entry #1",
            expectedZHSubstring: "第 1 条规则"
        )
        assertLocalizedInvalidEntry(
            { _ = try CustomRulesCodec.parseAndValidate(data: Data(#"[[["example.com"], "", 123]]"#.utf8), locale: $0) },
            expectedENSubstring: "Rule entry #1",
            expectedZHSubstring: "第 1 条规则"
        )
        assertLocalizedInvalidEntry(
            { _ = try CustomRulesCodec.parseAndValidate(data: Data(#"[[["example.com"], "", "1.2.3.4:443"]]"#.utf8), locale: $0) },
            expectedENSubstring: "Rule entry #1",
            expectedZHSubstring: "第 1 条规则"
        )
    }
}
