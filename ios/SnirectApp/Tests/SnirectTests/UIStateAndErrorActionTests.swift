import Foundation
import SnirectCore
import XCTest
@testable import Snirect

@MainActor
final class UIStateAndErrorActionTests: XCTestCase {
    func testProbeAllMarksAllUpstreamsFailedWhenSummaryHasErrorAndEmptyResults() {
        let servers = [
            "https://dns.alidns.com/dns-query",
            "tls://223.5.5.5",
        ]
        let summary = DNSProbeSummary(
            probeHost: "github.com",
            ok: false,
            results: [],
            error: "network offline"
        )

        let states = DNSSettingsView.resolvedProbeStates(for: servers, summary: summary)

        XCTAssertEqual(states.count, servers.count)
        for server in servers {
            XCTAssertEqual(states[server], .failed(.raw("network offline"), hint: nil))
        }
    }

    func testProbeAllMarksMissingUpstreamsNoResponseWhenSummaryErrorEmpty() throws {
        let json = """
        {
          "probe_host": "github.com",
          "ok": false,
          "results": [
            {
              "upstream": "https://dns.alidns.com/dns-query",
              "scheme": "https",
              "ok": true,
              "duration_ms": 42,
              "addresses": ["140.82.112.4"],
              "category": "",
              "error": "",
              "hint": ""
            },
            {
              "upstream": "tls://223.5.5.5",
              "scheme": "tls",
              "ok": false,
              "duration_ms": 5000,
              "addresses": [],
              "category": "timeout",
              "error": "TLS handshake timed out after 5s",
              "hint": "Check bootstrap DNS or switch to DoH over port 443."
            }
          ],
          "error": ""
        }
        """
        let summary = try JSONDecoder().decode(DNSProbeSummary.self, from: Data(json.utf8))
        let servers = [
            "https://dns.alidns.com/dns-query",
            "tls://223.5.5.5",
            "quic://dns.adguard-dns.com",
        ]

        let states = DNSSettingsView.resolvedProbeStates(for: servers, summary: summary)

        XCTAssertEqual(states["https://dns.alidns.com/dns-query"], .ok(42))
        XCTAssertEqual(
            states["tls://223.5.5.5"],
            .failed(
                .raw("TLS handshake timed out after 5s"),
                hint: "Check bootstrap DNS or switch to DoH over port 443."
            )
        )
        XCTAssertEqual(states["quic://dns.adguard-dns.com"], .failed(.noResponse, hint: nil))
    }

    func testLogsExportTextRespectsActiveFilters() {
        let entries = [
            LogEntry(id: 0, timestamp: "12:00:01", level: .info, message: "started", rawLine: "12:00:01 [INFO] started"),
            LogEntry(id: 1, timestamp: "12:00:02", level: .error, message: "boom", rawLine: "12:00:02 [ERROR] boom"),
        ]
        let allLogsText = "12:00:01 [INFO] started\n12:00:02 [ERROR] boom\n12:00:03 [DEBUG] extra"

        XCTAssertEqual(
            LogsView.exportText(entries: [entries[1]], allLogsText: allLogsText, hasActiveFilters: true),
            "12:00:02 [ERROR] boom"
        )
        XCTAssertEqual(
            LogsView.exportText(entries: [], allLogsText: allLogsText, hasActiveFilters: true),
            ""
        )
        XCTAssertEqual(
            LogsView.exportText(entries: entries, allLogsText: allLogsText, hasActiveFilters: false),
            allLogsText
        )
    }

    func testVPNErrorSupportsRetryConnectClassification() {
        XCTAssertTrue(VPNError.startFailed("timeout").supportsRetryConnect)
        XCTAssertTrue(VPNError.reconnectFailed("timeout").supportsRetryConnect)
        XCTAssertTrue(VPNError.loadConfigFailed("permission denied").supportsRetryConnect)

        XCTAssertFalse(VPNError.caNotGenerated.supportsRetryConnect)
        XCTAssertFalse(VPNError.certServerStartFailed.supportsRetryConnect)
        XCTAssertFalse(VPNError.openSafariFailed("http://127.0.0.1:8080/ca.cer").supportsRetryConnect)
        XCTAssertFalse(VPNError.raw("cert server error").supportsRetryConnect)
    }

    func testImportPreviewMessageIncludesClearedWarningWhenLocalDataIsErased() {
        let en = Locale(identifier: "en")
        let zh = Locale(identifier: "zh-Hans")

        let previewWithClears = SettingsBackupImportPreview(
            schemaVersion: 1,
            sourcePlatform: "ios",
            settings: SnirectSettings(),
            restoredFields: ["Custom Rules (Cleared)", "Excluded Domains (0 items)"],
            clearedFields: ["4 custom rules", "2 excluded domains"]
        )
        let messageEN = SettingsView.importPreviewMessage(previewWithClears, locale: en)
        XCTAssertTrue(messageEN.contains("Source platform: IOS"))
        XCTAssertTrue(messageEN.contains("Custom Rules (Cleared)"))
        XCTAssertTrue(messageEN.contains("Warning: This backup will erase"))
        XCTAssertTrue(messageEN.contains("4 custom rules"))
        XCTAssertTrue(messageEN.contains("2 excluded domains"))

        let previewWithoutClears = SettingsBackupImportPreview(
            schemaVersion: 1,
            sourcePlatform: "ios",
            settings: SnirectSettings(),
            restoredFields: ["Proxy Port (Auto)"],
            clearedFields: []
        )
        let cleanMessageEN = SettingsView.importPreviewMessage(previewWithoutClears, locale: en)
        XCTAssertFalse(cleanMessageEN.contains("Warning:"))

        let previewZH = SettingsBackupImportPreview(
            schemaVersion: 1,
            sourcePlatform: "ios",
            settings: SnirectSettings(),
            restoredFields: ["自定义规则（已清空）"],
            clearedFields: ["4 条自定义规则"]
        )
        let messageZH = SettingsView.importPreviewMessage(previewZH, locale: zh)
        XCTAssertTrue(messageZH.contains("警告：此备份将清除本机当前保存的"))
        XCTAssertTrue(messageZH.contains("4 条自定义规则"))
    }

    func testResetConfirmationMessageCountsAllCustomUserDataWithoutLeakingRawValues() throws {
        let en = Locale(identifier: "en")
        let zh = Locale(identifier: "zh-Hans")

        let defaultMessageEN = SettingsView.resetConfirmationMessage(for: SnirectSettings(), locale: en)
        XCTAssertTrue(defaultMessageEN.contains("Root CA"))
        XCTAssertTrue(defaultMessageEN.contains("cached upstream rules"))

        let customJSON = try CustomRulesCodec.encodeForSettings(
            alterHostname: ["secret.internal.example": "sni.secret.example"],
            hosts: ["secret.internal.example": "10.0.0.5"],
            locale: en
        )
        let populated = SnirectSettings(
            bypassDomains: ["bank.example.com"],
            onDemandSSIDs: ["PrivateHomeWiFi", "SecretOffice5G"],
            customRulesJSON: customJSON,
            excludeDomains: ["skip.example.org"],
            ruleUpdateURLs: ["https://rules.example.org/a.json", "https://rules.example.org/b.json"]
        )

        let populatedEN = SettingsView.resetConfirmationMessage(for: populated, locale: en)
        XCTAssertTrue(populatedEN.contains("3 custom rules"))
        XCTAssertTrue(populatedEN.contains("1 bypass rule"))
        XCTAssertTrue(populatedEN.contains("2 rule update URLs"))
        XCTAssertTrue(populatedEN.contains("2 On Demand Wi-Fi SSIDs"))
        XCTAssertTrue(populatedEN.contains("cached upstream rules"))
        XCTAssertFalse(populatedEN.contains("PrivateHomeWiFi"))
        XCTAssertFalse(populatedEN.contains("SecretOffice5G"))
        XCTAssertFalse(populatedEN.contains("secret.internal.example"))

        let populatedZH = SettingsView.resetConfirmationMessage(for: populated, locale: zh)
        XCTAssertTrue(populatedZH.contains("3 条自定义规则"))
        XCTAssertTrue(populatedZH.contains("1 条绕过规则"))
        XCTAssertTrue(populatedZH.contains("2 个规则更新源"))
        XCTAssertTrue(populatedZH.contains("2 个按需连接 Wi-Fi SSID"))
        XCTAssertTrue(populatedZH.contains("已缓存的上游规则"))
        XCTAssertFalse(populatedZH.contains("PrivateHomeWiFi"))
    }
}
