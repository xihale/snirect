import Foundation
import NetworkExtension
import SnirectCore
import XCTest
@testable import Snirect

@MainActor
final class VPNManagerCustomRulesSnapshotTests: XCTestCase {
    private func makeLargeCustomRulesJSON(sniCount: Int = 250, hostCount: Int = 250) throws -> String {
        var alterHostname: [String: String] = [:]
        var hosts: [String: String] = [:]
        alterHostname.reserveCapacity(sniCount)
        hosts.reserveCapacity(hostCount)

        for i in 0..<sniCount {
            let pattern = String(format: "sni-%03d.example.com", i)
            alterHostname[pattern] = i.isMultiple(of: 5) ? "" : String(format: "cdn-%03d.example.net", i)
        }
        for i in 0..<hostCount {
            let pattern = String(format: "host-%03d.example.org", i)
            let octet3 = (i / 250) + 1
            let octet4 = (i % 250) + 1
            hosts[pattern] = "10.20.\(octet3).\(octet4)"
        }

        return try CustomRulesCodec.encodeForSettings(
            alterHostname: alterHostname,
            hosts: hosts
        )
    }

    func testSnapshotMatchesParsedOverlayAndRepeatedReadsPerformZeroDecodes() throws {
        let suiteName = "com.xihale.snirect.tests.snapshot.reads.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let largeJSON = try makeLargeCustomRulesJSON(sniCount: 250, hostCount: 250)
        let initial = SnirectSettings(
            customRulesJSON: largeJSON,
            excludeDomains: ["skip-a.example.com", "skip-b.example.com"]
        )

        var decodeCount = 0
        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .disconnected,
            initialSettings: initial,
            settingsDefaults: defaults,
            customRulesOverlayDecoder: { rawJSON in
                decodeCount += 1
                return CustomRulesCodec.decodeStoredOverlay(rawJSON)
            }
        )

        XCTAssertEqual(decodeCount, 1)

        let expectedOverlay = initial.parsedCustomRulesOverlay()
        let expectedSNI = expectedOverlay.alterHostname.keys.sorted().map {
            CustomRulesSnapshot.SNIEntry(pattern: $0, sni: expectedOverlay.alterHostname[$0] ?? "")
        }
        let expectedHosts = expectedOverlay.hosts.keys.sorted().map {
            CustomRulesSnapshot.HostEntry(pattern: $0, target: expectedOverlay.hosts[$0] ?? "")
        }
        let enLocale = Locale(identifier: "en")
        let zhLocale = Locale(identifier: "zh-Hans")

        for _ in 0..<50 {
            let snapshot = manager.customRulesSnapshot
            XCTAssertEqual(snapshot.overlay, expectedOverlay)
            XCTAssertEqual(snapshot.sortedSNIEntries, expectedSNI)
            XCTAssertEqual(snapshot.sortedHostEntries, expectedHosts)
            XCTAssertEqual(snapshot.totalCount, initial.customRulesCount)
            XCTAssertEqual(snapshot.totalCount, 502)
            XCTAssertEqual(manager.rulesSummary(locale: enLocale), initial.rulesSummary(locale: enLocale))
            XCTAssertEqual(manager.rulesSummary(locale: zhLocale), initial.rulesSummary(locale: zhLocale))
        }

        XCTAssertEqual(decodeCount, 1)
    }

    func testUnrelatedUpdatesPerformZeroDecodes() async throws {
        let suiteName = "com.xihale.snirect.tests.snapshot.unrelated.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let largeJSON = try makeLargeCustomRulesJSON(sniCount: 250, hostCount: 250)
        let initial = SnirectSettings(customRulesJSON: largeJSON)

        var decodeCount = 0
        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .disconnected,
            initialSettings: initial,
            settingsDefaults: defaults,
            localClearLogsHandler: {},
            localReloadRulesHandler: { _ in
                RuleReloadResult(ok: true, matchDomains: ["example.com"])
            },
            localSyncRulesHandler: { _ in
                RuleSyncResult(
                    ok: true,
                    sourceURL: "https://example.com/rules.json",
                    hostsCount: 10,
                    alterCount: 20,
                    changed: false,
                    matchDomains: ["example.com"]
                )
            },
            customRulesOverlayDecoder: { rawJSON in
                decodeCount += 1
                return CustomRulesCodec.decodeStoredOverlay(rawJSON)
            }
        )

        XCTAssertEqual(decodeCount, 1)

        manager.updateSettings { $0.port = 8443 }
        manager.updateSettings { $0.ipv6.toggle() }
        manager.updateSettings { $0.coreLogLevel = .debug }
        manager.dismissLiveReloadNotice()
        await manager.clearLogs()
        _ = await manager.syncUpstreamRules()
        _ = await manager.saveRuleSettingsAndReload { $0.ruleUpdateURLs = ["https://example.com/custom.json"] }

        XCTAssertEqual(decodeCount, 1)
        XCTAssertEqual(manager.customRulesSnapshot.totalCount, 500)
        XCTAssertEqual(manager.rulesSummary(locale: Locale(identifier: "en")), "500 custom")
    }

    func testAllMutationPathsRefreshSnapshotCorrectly() async throws {
        let suiteName = "com.xihale.snirect.tests.snapshot.mutations.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        var decodeCount = 0
        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .disconnected,
            initialSettings: SnirectSettings(),
            settingsDefaults: defaults,
            localReloadRulesHandler: { _ in
                RuleReloadResult(ok: true, matchDomains: ["example.com"])
            },
            customRulesOverlayDecoder: { rawJSON in
                decodeCount += 1
                return CustomRulesCodec.decodeStoredOverlay(rawJSON)
            }
        )

        let enLocale = Locale(identifier: "en")
        XCTAssertEqual(decodeCount, 1)
        XCTAssertEqual(manager.customRulesSnapshot.totalCount, 0)
        XCTAssertEqual(manager.rulesSummary(locale: enLocale), "Built-in")

        // 1. updateSettings changing customRulesJSON
        let firstJSON = try CustomRulesCodec.encodeForSettings(
            alterHostname: ["b.example.com": "cdn-b.example.com", "a.example.com": ""],
            hosts: ["api.example.com": "10.0.0.1"]
        )
        manager.updateSettings { $0.customRulesJSON = firstJSON }
        XCTAssertEqual(decodeCount, 2)
        XCTAssertEqual(
            manager.customRulesSnapshot.sortedSNIEntries,
            [
                CustomRulesSnapshot.SNIEntry(pattern: "a.example.com", sni: ""),
                CustomRulesSnapshot.SNIEntry(pattern: "b.example.com", sni: "cdn-b.example.com"),
            ]
        )
        XCTAssertEqual(
            manager.customRulesSnapshot.sortedHostEntries,
            [CustomRulesSnapshot.HostEntry(pattern: "api.example.com", target: "10.0.0.1")]
        )
        XCTAssertEqual(manager.customRulesSnapshot.totalCount, 3)
        XCTAssertEqual(manager.rulesSummary(locale: enLocale), "3 custom")

        // 2. saveRuleSettingsAndReload changing only excludeDomains updates count without JSON reparse
        let excludeOutcome = await manager.saveRuleSettingsAndReload { s in
            s.excludeDomains = ["skip.example.com"]
        }
        XCTAssertEqual(excludeOutcome, .savedOffline)
        XCTAssertEqual(decodeCount, 2)
        XCTAssertEqual(manager.customRulesSnapshot.totalCount, 4)
        XCTAssertEqual(manager.rulesSummary(locale: enLocale), "4 custom")

        // 3. saveRuleSettingsAndReload changing customRulesJSON
        let secondJSON = try CustomRulesCodec.encodeForSettings(
            alterHostname: ["only.example.com": "edge.example.com"],
            hosts: [:]
        )
        let ruleOutcome = await manager.saveRuleSettingsAndReload { s in
            s.customRulesJSON = secondJSON
        }
        XCTAssertEqual(ruleOutcome, .savedOffline)
        XCTAssertEqual(decodeCount, 3)
        XCTAssertEqual(
            manager.customRulesSnapshot.sortedSNIEntries,
            [CustomRulesSnapshot.SNIEntry(pattern: "only.example.com", sni: "edge.example.com")]
        )
        XCTAssertTrue(manager.customRulesSnapshot.sortedHostEntries.isEmpty)
        XCTAssertEqual(manager.customRulesSnapshot.totalCount, 2)
        XCTAssertEqual(manager.rulesSummary(locale: enLocale), "2 custom")

        // 4. applyImportedSettings
        let importedJSON = try CustomRulesCodec.encodeForSettings(
            alterHostname: [:],
            hosts: ["imported.example.com": "10.1.2.3"]
        )
        let importedSettings = SnirectSettings(
            customRulesJSON: importedJSON,
            excludeDomains: []
        )
        manager.applyImportedSettings(importedSettings)
        XCTAssertEqual(decodeCount, 4)
        XCTAssertTrue(manager.customRulesSnapshot.sortedSNIEntries.isEmpty)
        XCTAssertEqual(
            manager.customRulesSnapshot.sortedHostEntries,
            [CustomRulesSnapshot.HostEntry(pattern: "imported.example.com", target: "10.1.2.3")]
        )
        XCTAssertEqual(manager.customRulesSnapshot.totalCount, 1)
        XCTAssertEqual(manager.rulesSummary(locale: enLocale), "1 custom")

        // 5. resetSettingsToDefaults
        manager.resetSettingsToDefaults()
        XCTAssertEqual(decodeCount, 5)
        XCTAssertTrue(manager.customRulesSnapshot.overlay.isEmpty)
        XCTAssertTrue(manager.customRulesSnapshot.sortedSNIEntries.isEmpty)
        XCTAssertTrue(manager.customRulesSnapshot.sortedHostEntries.isEmpty)
        XCTAssertEqual(manager.customRulesSnapshot.totalCount, 0)
        XCTAssertEqual(manager.rulesSummary(locale: enLocale), "Built-in")
    }

    func testSnapshotReadPerformanceBenchmarkWith500Rules() throws {
        let suiteName = "com.xihale.snirect.tests.snapshot.bench.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let largeJSON = try makeLargeCustomRulesJSON(sniCount: 250, hostCount: 250)
        let initial = SnirectSettings(customRulesJSON: largeJSON)

        var decodeCount = 0
        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .disconnected,
            initialSettings: initial,
            settingsDefaults: defaults,
            customRulesOverlayDecoder: { rawJSON in
                decodeCount += 1
                return CustomRulesCodec.decodeStoredOverlay(rawJSON)
            }
        )

        XCTAssertEqual(decodeCount, 1)
        let enLocale = Locale(identifier: "en")

        measure {
            var total = 0
            for _ in 0..<200 {
                let snapshot = manager.customRulesSnapshot
                total += snapshot.sortedSNIEntries.count + snapshot.sortedHostEntries.count
                _ = manager.rulesSummary(locale: enLocale)
            }
            XCTAssertEqual(total, 200 * 500)
        }

        XCTAssertEqual(decodeCount, 1)
    }
}
