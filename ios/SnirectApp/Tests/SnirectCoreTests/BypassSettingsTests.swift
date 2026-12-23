import Foundation
import SnirectCore
import XCTest

final class BypassSettingsTests: XCTestCase {
    // MARK: - SnirectSettings Codable & Backward Compatibility

    func testSettingsEncodeDecodeBypassFields() throws {
        let original = SnirectSettings(
            nameservers: ["https://dns.alidns.com/dns-query"],
            bootstrapDNS: ["tls://223.5.5.5"],
            checkHostname: CheckHostnameMode.strict.rawValue,
            ipv6: true,
            logLevel: CoreLogLevel.debug.rawValue,
            port: 8443,
            bypassDomains: ["bank.example", "*.pinned.example", "10.20.0.0/16"],
            bypassLAN: false
        )

        let data = try JSONEncoder().encode(original)
        let jsonObject = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(jsonObject["bypass_domains"] as? [String], ["bank.example", "*.pinned.example", "10.20.0.0/16"])
        XCTAssertEqual(jsonObject["bypass_lan"] as? Bool, false)

        let decoded = try JSONDecoder().decode(SnirectSettings.self, from: data)
        XCTAssertEqual(decoded, original)
    }

    func testSettingsDecodeLegacyJSONWithoutBypassKeys() throws {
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
        XCTAssertEqual(decoded.nameservers, ["https://cloudflare-dns.com/dns-query"])
        XCTAssertEqual(decoded.bootstrapDNS, ["1.1.1.1"])
        XCTAssertEqual(decoded.checkHostname, "strict")
        XCTAssertTrue(decoded.ipv6)
        XCTAssertEqual(decoded.logLevel, "warn")
        XCTAssertEqual(decoded.port, 7890)
        XCTAssertEqual(decoded.bypassDomains, [])
        XCTAssertTrue(decoded.bypassLAN)
    }

    // MARK: - SettingsValidator.validateBypassDomain

    func testValidateBypassDomainAcceptsValidEntriesAndNormalizes() {
        let cases: [(String, String)] = [
            ("example.com", "example.com"),
            ("  Bank.Example.COM  ", "bank.example.com"),
            ("sub.domain.example.", "sub.domain.example"),
            ("*.example.com", "*.example.com"),
            ("*.Bank.Example.", "*.bank.example"),
            ("192.168.1.1", "192.168.1.1"),
            ("10.0.0.0/8", "10.0.0.0/8"),
            ("192.168.0.0/32", "192.168.0.0/32"),
            ("0.0.0.0/0", "0.0.0.0/0"),
            ("2001:db8::1", "2001:db8::1"),
            ("[2001:DB8::1]", "2001:db8::1"),
            ("FD00::/8", "fd00::/8"),
            ("2001:db8::/128", "2001:db8::/128"),
        ]

        for (input, expected) in cases {
            let result = SettingsValidator.validateBypassDomain(input)
            XCTAssertTrue(result.isValid, "Expected '\(input)' to be valid, got error: \(result.errorMessage ?? "nil")")
            XCTAssertEqual(result.normalized, expected, "Unexpected normalized output for '\(input)'")
            XCTAssertNil(result.errorMessage)
        }
    }

    func testValidateBypassDomainRejectsInvalidEntries() {
        let invalidInputs = [
            "",
            "   \n\t  ",
            "example .com",
            "bank.example\tfoo",
            "https://example.com",
            "http://example.com/path",
            "tls://1.1.1.1",
            "example.com/path",
            "example.com/8",
            "*.example.com/login",
            "example.com?foo=bar",
            "example.com#section",
            "example.com:443",
            "127.0.0.1:8080",
            "[2001:db8::1]:443",
            "*example.com",
            "*.*.example.com",
            "a.*.example.com",
            "*.com",
            "*.",
            "*",
            "localhost",
            "invalid",
            "example.com..",
            "*.example.com..",
            "-example.com",
            "example-.com",
            "10.0.0.0/33",
            "10.0.0.0/-1",
            "10.0.0.0/",
            "10.0.0.0/8/16",
            "fd00::/129",
            "999.999.999.999",
        ]

        for input in invalidInputs {
            let result = SettingsValidator.validateBypassDomain(input)
            XCTAssertFalse(result.isValid, "Expected '\(input)' to be invalid")
            XCTAssertNil(result.normalized)
            XCTAssertNotNil(result.errorMessage)
        }
    }

    func testNormalizeBypassDomainsDeduplicatesCaseInsensitively() {
        let input = [
            "Bank.Example",
            "*.Pinned.Example",
            "bank.example",
            "  *.pinned.example.  ",
            "https://invalid.example",
            "10.0.0.0/8",
            "10.0.0.0/8",
        ]

        XCTAssertEqual(
            SettingsValidator.normalizeBypassDomains(input),
            ["bank.example", "*.pinned.example", "10.0.0.0/8"]
        )
    }

    // MARK: - proxyExceptionList & bypassSummary

    func testProxyExceptionListDefaultsMatchLegacyBehavior() {
        let settings = SnirectSettings()
        XCTAssertEqual(
            settings.proxyExceptionList,
            [
                "127.0.0.1",
                "localhost",
                "*.local",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
            ]
        )
        XCTAssertEqual(settings.bypassSummary(locale: Locale(identifier: "en")), "LAN")
        XCTAssertEqual(settings.bypassSummary(locale: Locale(identifier: "zh-Hans")), "局域网")
    }

    func testProxyExceptionListWithBypassLANDisabledKeepsLoopback() {
        let settings = SnirectSettings(
            bypassDomains: ["*.Bank.Example", "api.example.com"],
            bypassLAN: false
        )
        XCTAssertEqual(
            settings.proxyExceptionList,
            [
                "127.0.0.1",
                "localhost",
                "*.bank.example",
                "api.example.com",
            ]
        )
        XCTAssertEqual(settings.bypassSummary(locale: Locale(identifier: "en")), "2 rules")
        XCTAssertEqual(settings.bypassSummary(locale: Locale(identifier: "zh-Hans")), "2 项")
    }

    func testProxyExceptionListDeduplicatesLoopbackLANAndUserEntries() {
        let settings = SnirectSettings(
            bypassDomains: [
                "127.0.0.1",
                "10.0.0.0/8",
                "*.Bank.Example",
                "*.bank.example",
                "https://bad.example",
                "pinned.example",
            ],
            bypassLAN: true
        )

        XCTAssertEqual(
            settings.proxyExceptionList,
            [
                "127.0.0.1",
                "localhost",
                "*.local",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "*.bank.example",
                "pinned.example",
            ]
        )
        XCTAssertEqual(settings.bypassSummary(locale: Locale(identifier: "en")), "LAN · 6 rules")
        XCTAssertEqual(settings.bypassSummary(locale: Locale(identifier: "zh-Hans")), "局域网 · 6 项")
    }
}
