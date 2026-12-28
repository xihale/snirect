import Foundation
import SnirectCore
import XCTest

final class OnDemandSettingsTests: XCTestCase {
    // MARK: - SnirectSettings Codable & Backward Compatibility

    func testSettingsDefaultOnDemandValues() {
        let settings = SnirectSettings()
        XCTAssertFalse(settings.onDemandEnabled)
        XCTAssertEqual(settings.onDemandInterface, .any)
        XCTAssertEqual(settings.onDemandSSIDMode, .any)
        XCTAssertEqual(settings.onDemandSSIDs, [])
    }

    func testSettingsEncodeDecodeOnDemandFields() throws {
        let original = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Home Wi-Fi", "Office-5G"]
        )

        let data = try JSONEncoder().encode(original)
        let jsonObject = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(jsonObject["on_demand_enabled"] as? Bool, true)
        XCTAssertEqual(jsonObject["on_demand_interface"] as? String, "wifiOnly")
        XCTAssertEqual(jsonObject["on_demand_ssid_mode"] as? String, "exceptSpecific")
        XCTAssertEqual(jsonObject["on_demand_ssids"] as? [String], ["Home Wi-Fi", "Office-5G"])

        let decoded = try JSONDecoder().decode(SnirectSettings.self, from: data)
        XCTAssertEqual(decoded, original)
    }

    func testSettingsDecodeLegacyJSONWithoutOnDemandKeys() throws {
        let legacyJSON = """
        {
          "nameservers": ["https://cloudflare-dns.com/dns-query"],
          "bootstrap_dns": ["1.1.1.1"],
          "check_hostname": "strict",
          "ipv6": true,
          "log_level": "warn",
          "port": 7890
        }
        """

        let decoded = try JSONDecoder().decode(SnirectSettings.self, from: Data(legacyJSON.utf8))
        XCTAssertFalse(decoded.onDemandEnabled)
        XCTAssertEqual(decoded.onDemandInterface, .any)
        XCTAssertEqual(decoded.onDemandSSIDMode, .any)
        XCTAssertEqual(decoded.onDemandSSIDs, [])
    }

    func testSettingsDecodeUnknownOnDemandEnumValuesFallsBackSafely() throws {
        let json = """
        {
          "on_demand_enabled": true,
          "on_demand_interface": "ethernetOnly",
          "on_demand_ssid_mode": "unknownMode",
          "on_demand_ssids": ["Office"]
        }
        """

        let decoded = try JSONDecoder().decode(SnirectSettings.self, from: Data(json.utf8))
        XCTAssertTrue(decoded.onDemandEnabled)
        XCTAssertEqual(decoded.onDemandInterface, .any)
        XCTAssertEqual(decoded.onDemandSSIDMode, .any)
        XCTAssertEqual(decoded.onDemandSSIDs, ["Office"])
    }

    func testOnDemandChangesDoNotCountAsTunnelConfigChanges() {
        let base = SnirectSettings()
        var modified = base
        modified.onDemandEnabled = true
        modified.onDemandInterface = .wifiOnly
        modified.onDemandSSIDMode = .exceptSpecific
        modified.onDemandSSIDs = ["Home"]

        XCTAssertFalse(base.hasTunnelConfigChanges(comparedTo: modified))
        XCTAssertTrue(base.hasOnDemandChanges(comparedTo: modified))

        modified.port = 8080
        XCTAssertTrue(base.hasTunnelConfigChanges(comparedTo: modified))
    }

    // MARK: - SettingsValidator.validateSSID

    func testValidateSSIDAcceptsValidEntriesAndTrimsWhitespace() {
        let thirtyTwoASCII = String(repeating: "a", count: 32)
        let thirtyUTF8Bytes = String(repeating: "网", count: 10) // 10 * 3 = 30 bytes
        let cases: [(String, String)] = [
            ("Home Wi-Fi", "Home Wi-Fi"),
            ("  Office-5G  ", "Office-5G"),
            ("\n  Cafe_Guest \t", "Cafe_Guest"),
            (thirtyTwoASCII, thirtyTwoASCII),
            (thirtyUTF8Bytes, thirtyUTF8Bytes),
        ]

        for (input, expected) in cases {
            let result = SettingsValidator.validateSSID(input)
            XCTAssertTrue(result.isValid, "Expected '\(input)' to be valid, got error: \(result.errorMessage ?? "nil")")
            XCTAssertEqual(result.normalized, expected)
            XCTAssertNil(result.errorMessage)
        }
    }

    func testValidateSSIDRejectsInvalidEntries() {
        let thirtyThreeASCII = String(repeating: "a", count: 33)
        let thirtyThreeUTF8Bytes = String(repeating: "网", count: 11) // 11 * 3 = 33 bytes
        let invalidInputs = [
            "",
            "   \n\t  ",
            "Home\nWiFi",
            "Home\rWiFi",
            "Home\tWiFi",
            "Home\u{0000}WiFi",
            "Home\u{0007}WiFi",
            thirtyThreeASCII,
            thirtyThreeUTF8Bytes,
        ]

        for input in invalidInputs {
            let result = SettingsValidator.validateSSID(input)
            XCTAssertFalse(result.isValid, "Expected '\(input)' to be invalid")
            XCTAssertNil(result.normalized)
            XCTAssertNotNil(result.errorMessage)
        }
    }

    func testValidateSSIDRejectsDuplicatesCaseSensitively() {
        let existing: Set<String> = ["Home Wi-Fi"]

        let duplicate = SettingsValidator.validateSSID("  Home Wi-Fi  ", existingSSIDs: existing)
        XCTAssertFalse(duplicate.isValid)
        XCTAssertNil(duplicate.normalized)
        XCTAssertNotNil(duplicate.errorMessage)

        let differentCase = SettingsValidator.validateSSID("home wi-fi", existingSSIDs: existing)
        XCTAssertTrue(differentCase.isValid)
        XCTAssertEqual(differentCase.normalized, "home wi-fi")
    }

    func testNormalizeSSIDsDeduplicatesAndFiltersInvalid() {
        let input = [
            "  Home Wi-Fi  ",
            "Home Wi-Fi",
            "",
            "Bad\tSSID",
            String(repeating: "x", count: 33),
            "Office-5G",
            "home wi-fi",
        ]

        XCTAssertEqual(
            SettingsValidator.normalizeSSIDs(input),
            ["Home Wi-Fi", "Office-5G", "home wi-fi"]
        )
    }

    // MARK: - onDemandSummary

    func testOnDemandSummaryLocalization() {
        let off = SnirectSettings()
        XCTAssertEqual(off.onDemandSummary(locale: Locale(identifier: "en")), "Off")
        XCTAssertEqual(off.onDemandSummary(locale: Locale(identifier: "zh-Hans")), "关闭")

        let anyNetwork = SnirectSettings(onDemandEnabled: true, onDemandInterface: .any, onDemandSSIDMode: .any)
        XCTAssertEqual(anyNetwork.onDemandSummary(locale: Locale(identifier: "en")), "Any Network")
        XCTAssertEqual(anyNetwork.onDemandSummary(locale: Locale(identifier: "zh-Hans")), "任意网络")

        let exceptHome = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Home"]
        )
        XCTAssertEqual(exceptHome.onDemandSummary(locale: Locale(identifier: "en")), "Wi-Fi Only · Except 1")
        XCTAssertEqual(exceptHome.onDemandSummary(locale: Locale(identifier: "zh-Hans")), "仅 Wi-Fi · 排除 1 个")

        let wifiOnlyNeedsSSID = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: []
        )
        XCTAssertTrue(wifiOnlyNeedsSSID.isOnDemandPausedForMissingSSIDs)
        XCTAssertEqual(wifiOnlyNeedsSSID.onDemandSummary(locale: Locale(identifier: "en")), "Wi-Fi Only · Needs SSID")
        XCTAssertEqual(wifiOnlyNeedsSSID.onDemandSummary(locale: Locale(identifier: "zh-Hans")), "仅 Wi-Fi · 需添加 Wi-Fi")

        let anyNeedsSSID = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .any,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: ["   "]
        )
        XCTAssertTrue(anyNeedsSSID.isOnDemandPausedForMissingSSIDs)
        XCTAssertEqual(anyNeedsSSID.onDemandSummary(locale: Locale(identifier: "en")), "Any Network · Needs SSID")
        XCTAssertEqual(anyNeedsSSID.onDemandSummary(locale: Locale(identifier: "zh-Hans")), "任意网络 · 需添加 Wi-Fi")

        let onlyOne = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: ["Office"]
        )
        XCTAssertFalse(onlyOne.isOnDemandPausedForMissingSSIDs)
        XCTAssertEqual(onlyOne.onDemandSummary(locale: Locale(identifier: "en")), "Wi-Fi Only · 1 SSID")
        XCTAssertEqual(onlyOne.onDemandSummary(locale: Locale(identifier: "zh-Hans")), "仅 Wi-Fi · 仅 1 个 Wi-Fi")

        let cellularOnlySpecific = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .cellularOnly,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: []
        )
        XCTAssertFalse(cellularOnlySpecific.isOnDemandPausedForMissingSSIDs)
        XCTAssertEqual(cellularOnlySpecific.onDemandSummary(locale: Locale(identifier: "en")), "Cellular Only")
        XCTAssertEqual(cellularOnlySpecific.onDemandSummary(locale: Locale(identifier: "zh-Hans")), "仅蜂窝网络")
    }
}
