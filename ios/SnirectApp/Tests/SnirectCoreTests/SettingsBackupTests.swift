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

    // MARK: - Localization (en & zh-Hans)

    private func containsCJK(_ text: String) -> Bool {
        text.unicodeScalars.contains { scalar in
            (0x4E00...0x9FFF).contains(scalar.value)
        }
    }

    func testSettingsBackupErrorLocalizedDescriptionsForEnglishAndSimplifiedChinese() {
        let en = Locale(identifier: "en")
        let zh = Locale(identifier: "zh-Hans")

        let cases: [(SettingsBackupError, String, String)] = [
            (
                .fileTooLarge(actualBytes: 2_097_152, maxBytes: SettingsBackupLimits.maxBackupBytes),
                "Backup file is too large (2,097,152 bytes), exceeding the 1 MiB limit.",
                "备份文件过大（2,097,152 字节），超过 1 MiB 限制。"
            ),
            (
                .emptyPayload,
                "Backup file is empty.",
                "备份文件内容为空。"
            ),
            (
                .malformedJSON("bad token"),
                "Backup file is not valid JSON: bad token",
                "备份文件不是有效的 JSON 格式：bad token"
            ),
            (
                .missingSchemaVersion,
                "Backup file is missing the required schema_version field.",
                "备份文件缺少必需的 schema_version 字段。"
            ),
            (
                .unsupportedSchemaVersion(9),
                "Unsupported backup version schema_version=9 (maximum supported: 1).",
                "不支持的备份版本 schema_version=9（当前最高支持 1）。"
            ),
            (
                .invalidField("Custom field error"),
                "Custom field error",
                "Custom field error"
            ),
            (
                .noSettingsToRestore,
                "Backup file contains no restorable settings.",
                "备份文件中未包含可恢复的设置项。"
            ),
        ]

        for (error, expectedEN, expectedZH) in cases {
            let actualEN = error.localizedDescription(locale: en)
            let actualZH = error.localizedDescription(locale: zh)
            XCTAssertEqual(actualEN, expectedEN)
            XCTAssertFalse(containsCJK(actualEN), "English error should not contain CJK: \(actualEN)")
            XCTAssertEqual(actualZH, expectedZH)
        }
    }

    func testPreviewBackupInvalidFieldErrorsForEnglishAndSimplifiedChinese() {
        let en = Locale(identifier: "en")
        let zh = Locale(identifier: "zh-Hans")

        let cases: [(payload: String, expectedENSubstring: String, expectedZHSubstring: String)] = [
            (
                #"{"schema_version": 1, "shared": {"nameservers": ["http://bad.example"]}}"#,
                #"Invalid upstream DNS "http://bad.example":"#,
                "上游 DNS「http://bad.example」无效："
            ),
            (
                #"{"schema_version": 1, "shared": {"nameservers": ["tls://1.1.1.1", "TLS://1.1.1.1"]}}"#,
                "Duplicate upstream DNS entry: TLS://1.1.1.1",
                "上游 DNS 包含重复项：TLS://1.1.1.1"
            ),
            (
                #"{"schema_version": 1, "shared": {"bootstrap_dns": ["1.1.1.1,8.8.8.8"]}}"#,
                #"Invalid bootstrap DNS "1.1.1.1,8.8.8.8": cannot be empty or contain commas"#,
                "引导 DNS「1.1.1.1,8.8.8.8」无效：不能为空或包含逗号"
            ),
            (
                #"{"schema_version": 1, "shared": {"bootstrap_dns": ["bad host"]}}"#,
                #"Invalid bootstrap DNS "bad host":"#,
                "引导 DNS「bad host」无效："
            ),
            (
                #"{"schema_version": 1, "shared": {"log_level": "trace"}}"#,
                #"Invalid log level "trace". Expected debug, info, warn, or error."#,
                "日志级别「trace」无效，应为 debug、info、warn 或 error。"
            ),
            (
                #"{"schema_version": 1, "shared": {"check_hostname": "maybe"}}"#,
                #"Invalid hostname check mode "maybe". Expected strict, loose, or off."#,
                "主机名校验模式「maybe」无效，应为 strict、loose 或 off。"
            ),
            (
                #"{"schema_version": 1, "shared": {"custom_rules_json": "{not-json"}}"#,
                "Invalid custom rules JSON:",
                "自定义规则 JSON 无效："
            ),
            (
                #"{"schema_version": 1, "shared": {"exclude_domains": ["https://bad.example"]}}"#,
                #"Invalid excluded domain "https://bad.example":"#,
                "排除域名「https://bad.example」无效："
            ),
            (
                #"{"schema_version": 1, "shared": {"rule_update_urls": ["ftp://bad.example/rules.json"]}}"#,
                #"Invalid rule update URL "ftp://bad.example/rules.json":"#,
                "规则更新源「ftp://bad.example/rules.json」无效："
            ),
            (
                #"{"schema_version": 1, "ios": {"port": 70000}}"#,
                #"Invalid proxy port "70000":"#,
                "代理端口「70000」无效："
            ),
            (
                #"{"schema_version": 1, "ios": {"on_demand_interface": "ethernet"}}"#,
                #"Invalid Connect On Demand network type "ethernet". Expected any, wifiOnly, or cellularOnly."#,
                "按需连接网络类型「ethernet」无效，应为 any、wifiOnly 或 cellularOnly。"
            ),
            (
                #"{"schema_version": 1, "ios": {"on_demand_ssid_mode": "blocklist"}}"#,
                #"Invalid Connect On Demand Wi-Fi rule "blocklist". Expected any, onlySpecific, or exceptSpecific."#,
                "按需连接 Wi-Fi 规则「blocklist」无效，应为 any、onlySpecific 或 exceptSpecific。"
            ),
            (
                #"{"schema_version": 1, "ios": {"on_demand_ssids": ["   "]}}"#,
                #"Invalid Connect On Demand Wi-Fi SSID "   ":"#,
                "按需连接 Wi-Fi SSID「   」无效："
            ),
        ]

        for testCase in cases {
            let data = Data(testCase.payload.utf8)

            XCTAssertThrowsError(try SnirectSettings.previewBackup(from: data, locale: en)) { error in
                guard let backupError = error as? SettingsBackupError else {
                    return XCTFail("Expected SettingsBackupError, got \(error)")
                }
                let message = backupError.localizedDescription(locale: en)
                XCTAssertTrue(
                    message.contains(testCase.expectedENSubstring),
                    "Expected English error '\(message)' to contain '\(testCase.expectedENSubstring)'"
                )
                XCTAssertFalse(containsCJK(message), "English error should not contain CJK: \(message)")
            }

            XCTAssertThrowsError(try SnirectSettings.previewBackup(from: data, locale: zh)) { error in
                guard let backupError = error as? SettingsBackupError else {
                    return XCTFail("Expected SettingsBackupError, got \(error)")
                }
                let message = backupError.localizedDescription(locale: zh)
                XCTAssertTrue(
                    message.contains(testCase.expectedZHSubstring),
                    "Expected Chinese error '\(message)' to contain '\(testCase.expectedZHSubstring)'"
                )
            }
        }
    }

    func testPreviewBackupRestoredFieldsForEnglishAndSimplifiedChinese() throws {
        let en = Locale(identifier: "en")
        let zh = Locale(identifier: "zh-Hans")

        let customJSON = try CustomRulesCodec.encodeForSettings(
            alterHostname: ["example.org": ""],
            hosts: ["example.org": "1.2.3.4"],
            locale: en
        )
        let fullSettings = SnirectSettings(
            nameservers: ["https://dns.alidns.com/dns-query", "tls://223.5.5.5"],
            bootstrapDNS: ["tls://223.5.5.5"],
            checkHostname: CheckHostnameMode.strict.rawValue,
            ipv6: true,
            logLevel: CoreLogLevel.debug.rawValue,
            port: 8443,
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Home Wi-Fi", "Office-5G"],
            customRulesJSON: customJSON,
            excludeDomains: ["skip.example.org"],
            ruleUpdateURLs: ["https://rules.example.org/a.json", "https://rules.example.org/b.json"]
        )
        let data = try fullSettings.exportBackupData(exportedAt: Date(timeIntervalSince1970: 1_766_361_600))

        let previewEN = try SnirectSettings.previewBackup(from: data, locale: en)
        XCTAssertEqual(previewEN.restoredFields, [
            "Upstream DNS (2 items)",
            "Bootstrap DNS (1 item)",
            "Log Level (DEBUG)",
            "IPv6 (On)",
            "Hostname Check (Strict)",
            "Custom Rules",
            "Excluded Domains (1 item)",
            "Rule Update Sources (2 items)",
            "Proxy Port (8443)",
            "Bypass Rules (0 rules)",
            "LAN Bypass (On)",
            "Connect On Demand (On)",
            "Connect On Demand Network (Wi-Fi Only)",
            "Connect On Demand Wi-Fi Rule (Except Specific SSIDs)",
            "Connect On Demand Wi-Fi SSIDs (2 items)",
        ])
        for field in previewEN.restoredFields {
            XCTAssertFalse(containsCJK(field), "English restoredField should not contain CJK: \(field)")
        }

        let previewZH = try SnirectSettings.previewBackup(from: data, locale: zh)
        XCTAssertEqual(previewZH.restoredFields, [
            "上游 DNS（2 项）",
            "引导 DNS（1 项）",
            "日志级别（DEBUG）",
            "IPv6（开启）",
            "主机名校验（严格）",
            "自定义规则",
            "排除域名（1 项）",
            "规则更新源（2 项）",
            "代理端口（8443）",
            "绕过规则（0 项）",
            "绕过局域网（开启）",
            "按需连接（开启）",
            "按需连接网络（仅 Wi-Fi）",
            "按需连接 Wi-Fi 规则（排除指定 Wi-Fi）",
            "按需连接 Wi-Fi SSID（2 项）",
        ])

        // Also verify singular/off/auto variants.
        let minimalPayload = """
        {
          "schema_version": 1,
          "shared": {
            "nameservers": ["tls://1.1.1.1"],
            "ipv6": false
          },
          "ios": {
            "port": 0,
            "on_demand_enabled": false,
            "on_demand_ssids": ["Office"]
          }
        }
        """
        let minimalData = Data(minimalPayload.utf8)
        let minimalEN = try SnirectSettings.previewBackup(from: minimalData, locale: en)
        XCTAssertEqual(minimalEN.restoredFields, [
            "Upstream DNS (1 item)",
            "IPv6 (Off)",
            "Proxy Port (Auto)",
            "Connect On Demand (Off)",
            "Connect On Demand Wi-Fi SSIDs (1 item)",
        ])

        let minimalZH = try SnirectSettings.previewBackup(from: minimalData, locale: zh)
        XCTAssertEqual(minimalZH.restoredFields, [
            "上游 DNS（1 项）",
            "IPv6（关闭）",
            "代理端口（自动）",
            "按需连接（关闭）",
            "按需连接 Wi-Fi SSID（1 项）",
        ])
    }

    func testExportAndImportRoundTripPreservesBypassDomainsAndBypassLAN() throws {
        let original = SnirectSettings(
            nameservers: ["https://dns.alidns.com/dns-query"],
            bootstrapDNS: ["tls://223.5.5.5"],
            checkHostname: CheckHostnameMode.strict.rawValue,
            ipv6: true,
            logLevel: CoreLogLevel.warn.rawValue,
            port: 8443,
            bypassDomains: ["bank.example.com", "*.corp.local", "192.168.50.1", "10.20.0.0/16", "fd00::/8"],
            bypassLAN: false
        )

        let data = try original.exportBackupData(exportedAt: Date(timeIntervalSince1970: 1_766_361_600))
        let jsonString = try XCTUnwrap(String(data: data, encoding: .utf8))

        XCTAssertTrue(jsonString.contains("\"schema_version\" : 1") || jsonString.contains("\"schema_version\":1"))
        XCTAssertTrue(jsonString.contains("\"bypass_domains\""))
        XCTAssertTrue(jsonString.contains("\"bypass_lan\""))
        XCTAssertFalse(jsonString.contains("ca.key"))
        XCTAssertFalse(jsonString.contains("snirect.log"))

        let preview = try SnirectSettings.previewBackup(from: data, locale: Locale(identifier: "en"))
        XCTAssertEqual(preview.schemaVersion, 1)
        XCTAssertEqual(preview.sourcePlatform, "ios")
        XCTAssertEqual(preview.settings, original)
        XCTAssertTrue(preview.restoredFields.contains { $0.contains("Bypass Rules") && $0.contains("5") })
        XCTAssertTrue(preview.restoredFields.contains { $0.contains("LAN Bypass") })
    }

    func testImportNormalizesBypassDomains() throws {
        let payload = """
        {
          "schema_version": 1,
          "platform": "ios",
          "ios": {
            "bypass_domains": [" Example.COM. ", "*.Sub.Example.COM.", "[2001:db8::1]"],
            "bypass_lan": true
          }
        }
        """

        let preview = try SnirectSettings.previewBackup(
            from: Data(payload.utf8),
            mergingInto: SnirectSettings(bypassDomains: ["old.example.com"], bypassLAN: false),
            locale: Locale(identifier: "en")
        )
        XCTAssertEqual(preview.settings.bypassDomains, ["example.com", "*.sub.example.com", "2001:db8::1"])
        XCTAssertTrue(preview.settings.bypassLAN)
    }

    func testImportRejectsInvalidAndDuplicateBypassDomains() {
        let base = SnirectSettings(
            bypassDomains: ["existing.example.com"],
            bypassLAN: false
        )
        let cases: [(String, String)] = [
            (#"{"schema_version": 1, "ios": {"bypass_domains": ["   "]}}"#, "empty bypass domain"),
            (#"{"schema_version": 1, "ios": {"bypass_domains": ["https://example.com"]}}"#, "scheme in bypass domain"),
            (#"{"schema_version": 1, "ios": {"bypass_domains": ["example.com/path"]}}"#, "path in bypass domain"),
            (#"{"schema_version": 1, "ios": {"bypass_domains": ["example.com:443"]}}"#, "port in bypass domain"),
            (#"{"schema_version": 1, "ios": {"bypass_domains": ["*example.com"]}}"#, "invalid wildcard bypass domain"),
            (#"{"schema_version": 1, "ios": {"bypass_domains": ["10.0.0.0/33"]}}"#, "invalid CIDR prefix"),
            (#"{"schema_version": 1, "ios": {"bypass_domains": ["example.com", "example.com"]}}"#, "exact duplicate bypass domain"),
            (#"{"schema_version": 1, "ios": {"bypass_domains": ["Example.COM", "example.com."]}}"#, "normalized duplicate bypass domain"),
            (#"{"schema_version": 1, "ios": {"bypass_domains": ["[fd00::1]", "fd00::1"]}}"#, "IPv6 duplicate bypass domain"),
        ]

        for (payload, label) in cases {
            XCTAssertThrowsError(
                try SnirectSettings.previewBackup(from: Data(payload.utf8), mergingInto: base),
                "Expected invalidField error for \(label)"
            ) { error in
                guard case SettingsBackupError.invalidField = error else {
                    return XCTFail("Expected .invalidField for \(label), got \(error)")
                }
            }
        }
    }

    func testImportLegacyV1AndAndroidBackupsPreserveBaseBypassSettings() throws {
        let base = SnirectSettings(
            port: 7890,
            bypassDomains: ["bank.example.com", "*.internal.lan"],
            bypassLAN: false
        )

        let legacyIOSBackup = """
        {
          "schema_version": 1,
          "platform": "ios",
          "ios": {
            "port": 8080
          }
        }
        """
        let iosPreview = try SnirectSettings.previewBackup(
            from: Data(legacyIOSBackup.utf8),
            mergingInto: base
        )
        XCTAssertEqual(iosPreview.settings.port, 8080)
        XCTAssertEqual(iosPreview.settings.bypassDomains, base.bypassDomains)
        XCTAssertEqual(iosPreview.settings.bypassLAN, base.bypassLAN)

        let androidBackup = """
        {
          "schema_version": 1,
          "platform": "android",
          "shared": {
            "ipv6": true,
            "log_level": "debug"
          },
          "android": {
            "mtu": 1420
          }
        }
        """
        let androidPreview = try SnirectSettings.previewBackup(
            from: Data(androidBackup.utf8),
            mergingInto: base
        )
        XCTAssertTrue(androidPreview.settings.ipv6)
        XCTAssertEqual(androidPreview.settings.coreLogLevel, .debug)
        XCTAssertEqual(androidPreview.settings.bypassDomains, base.bypassDomains)
        XCTAssertEqual(androidPreview.settings.bypassLAN, base.bypassLAN)
    }

    func testImportEmptyBypassDomainsClearsBaseBypassDomains() throws {
        let base = SnirectSettings(
            bypassDomains: ["bank.example.com"],
            bypassLAN: false
        )
        let payload = #"{"schema_version": 1, "ios": {"bypass_domains": []}}"#
        let preview = try SnirectSettings.previewBackup(
            from: Data(payload.utf8),
            mergingInto: base,
            locale: Locale(identifier: "en")
        )
        XCTAssertEqual(preview.settings.bypassDomains, [])
        XCTAssertFalse(preview.settings.bypassLAN)
        XCTAssertEqual(preview.restoredFields, ["Bypass Rules (0 rules)"])
        XCTAssertEqual(preview.clearedFields, ["1 bypass rule"])
    }

    func testPreviewBackupReportsEmptyRuleFieldsAndClearedFields() throws {
        let en = Locale(identifier: "en")
        let zh = Locale(identifier: "zh-Hans")

        let baseCustomJSON = try CustomRulesCodec.encodeForSettings(
            alterHostname: [
                "a.example.org": "sni.a.example.org",
                "b.example.org": "",
            ],
            hosts: [
                "a.example.org": "1.2.3.4",
                "c.example.org": "5.6.7.8",
            ],
            locale: en
        )
        let base = SnirectSettings(
            bypassDomains: ["bank.example.com", "*.corp.local"],
            onDemandSSIDs: ["Home Wi-Fi"],
            customRulesJSON: baseCustomJSON,
            excludeDomains: ["skip1.example.org", "skip2.example.org"],
            ruleUpdateURLs: ["https://rules.example.org/custom.json"]
        )

        let cleanBackupData = try SnirectSettings().exportBackupData(
            exportedAt: Date(timeIntervalSince1970: 1_766_361_600)
        )

        let previewEN = try SnirectSettings.previewBackup(from: cleanBackupData, mergingInto: base, locale: en)
        XCTAssertEqual(previewEN.settings.customRulesJSON, "")
        XCTAssertEqual(previewEN.settings.excludeDomains, [])
        XCTAssertEqual(previewEN.settings.ruleUpdateURLs, [])
        XCTAssertEqual(previewEN.settings.bypassDomains, [])
        XCTAssertEqual(previewEN.settings.onDemandSSIDs, [])
        XCTAssertTrue(previewEN.restoredFields.contains("Custom Rules (Cleared)"))
        XCTAssertTrue(previewEN.restoredFields.contains("Excluded Domains (0 items)"))
        XCTAssertTrue(previewEN.restoredFields.contains("Rule Update Sources (0 items)"))
        XCTAssertTrue(previewEN.restoredFields.contains("Bypass Rules (0 rules)"))
        XCTAssertTrue(previewEN.restoredFields.contains("Connect On Demand Wi-Fi SSIDs (0 items)"))
        XCTAssertEqual(previewEN.clearedFields, [
            "4 custom rules",
            "2 excluded domains",
            "1 rule update URL",
            "2 bypass rules",
            "1 Connect On Demand Wi-Fi SSID",
        ])
        for field in previewEN.restoredFields + previewEN.clearedFields {
            XCTAssertFalse(containsCJK(field), "English field should not contain CJK: \(field)")
        }

        let previewZH = try SnirectSettings.previewBackup(from: cleanBackupData, mergingInto: base, locale: zh)
        XCTAssertTrue(previewZH.restoredFields.contains("自定义规则（已清空）"))
        XCTAssertTrue(previewZH.restoredFields.contains("排除域名（0 项）"))
        XCTAssertTrue(previewZH.restoredFields.contains("规则更新源（0 项）"))
        XCTAssertEqual(previewZH.clearedFields, [
            "4 条自定义规则",
            "2 个排除域名",
            "1 个规则更新源",
            "2 条绕过规则",
            "1 个按需连接 Wi-Fi SSID",
        ])
    }

    func testPreviewBackupEmptyRuleFieldsOverEmptyBaseHasNoClearedFields() throws {
        let en = Locale(identifier: "en")
        let payload = """
        {
          "schema_version": 1,
          "platform": "ios",
          "shared": {
            "custom_rules_json": "",
            "exclude_domains": [],
            "rule_update_urls": []
          }
        }
        """
        let preview = try SnirectSettings.previewBackup(
            from: Data(payload.utf8),
            mergingInto: SnirectSettings(),
            locale: en
        )
        XCTAssertEqual(preview.restoredFields, [
            "Custom Rules (Cleared)",
            "Excluded Domains (0 items)",
            "Rule Update Sources (0 items)",
        ])
        XCTAssertTrue(preview.clearedFields.isEmpty)
    }

    func testPreviewBackupEmptyCustomRulesObjectClearsBaseCustomRules() throws {
        let en = Locale(identifier: "en")
        let baseCustomJSON = try CustomRulesCodec.encodeForSettings(
            alterHostname: ["example.org": ""],
            hosts: [:],
            locale: en
        )
        let base = SnirectSettings(customRulesJSON: baseCustomJSON)
        let payload = #"{"schema_version": 1, "shared": {"custom_rules_json": "{}"}}"#

        let preview = try SnirectSettings.previewBackup(
            from: Data(payload.utf8),
            mergingInto: base,
            locale: en
        )
        XCTAssertEqual(preview.restoredFields, ["Custom Rules (Cleared)"])
        XCTAssertEqual(preview.clearedFields, ["1 custom rule"])
    }
}
