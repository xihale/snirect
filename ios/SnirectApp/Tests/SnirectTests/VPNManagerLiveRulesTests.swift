import Foundation
import NetworkExtension
import SnirectCore
import XCTest
@testable import Snirect

@MainActor
final class VPNManagerLiveRulesTests: XCTestCase {
    func testSaveRuleWhileConnectedAppliesLiveWithoutSettingPendingChanges() async throws {
        let suiteName = "com.xihale.snirect.tests.liverules.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        var sentCommands: [String] = []
        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .connected,
            initialSettings: SnirectSettings(),
            settingsDefaults: defaults,
            providerMessageSender: { command in
                sentCommands.append(command)
                let response = TunnelRuleIPCResponse(
                    ok: true,
                    matchDomainsCount: 50,
                    networkSettingsUpdated: true,
                    requiresReconnect: false
                )
                return try? JSONEncoder().encode(response)
            }
        )

        let outcome = await manager.saveRuleSettingsAndReload { s in
            s.excludeDomains = ["broken.example.com"]
        }

        XCTAssertEqual(outcome, .appliedLive(matchDomainsCount: 50))
        XCTAssertFalse(manager.hasPendingConfigChanges)
        XCTAssertNil(manager.liveReloadNotice)
        XCTAssertEqual(sentCommands.count, 1)
        XCTAssertTrue(sentCommands[0].hasPrefix("reloadRules:"))
        XCTAssertEqual(SnirectSettings.load(from: defaults).excludeDomains, ["broken.example.com"])
    }

    func testSaveRuleWhileConnectedSetsPendingAndNoticeWhenNetworkRefreshFails() async throws {
        let suiteName = "com.xihale.snirect.tests.liverules.fail.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .connected,
            initialSettings: SnirectSettings(),
            settingsDefaults: defaults,
            providerMessageSender: { _ in
                let response = TunnelRuleIPCResponse(
                    ok: false,
                    error: "setTunnelNetworkSettings failed",
                    matchDomainsCount: 50,
                    networkSettingsUpdated: false,
                    requiresReconnect: true
                )
                return try? JSONEncoder().encode(response)
            }
        )

        let outcome = await manager.saveRuleSettingsAndReload { s in
            s.excludeDomains = ["broken.example.com"]
        }

        XCTAssertEqual(outcome, .savedNeedsReconnect("setTunnelNetworkSettings failed"))
        XCTAssertTrue(manager.hasPendingConfigChanges)
        XCTAssertEqual(manager.liveReloadNotice, "setTunnelNetworkSettings failed")
    }

    func testSyncUpstreamRulesWhileConnectedAppliesLiveAndSavesMetadata() async throws {
        let suiteName = "com.xihale.snirect.tests.sync.live.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .connected,
            initialSettings: SnirectSettings(),
            settingsDefaults: defaults,
            providerMessageSender: { command in
                XCTAssertEqual(command, "syncRules")
                let response = TunnelRuleIPCResponse(
                    ok: true,
                    matchDomainsCount: 120,
                    networkSettingsUpdated: true,
                    requiresReconnect: false,
                    sourceURL: "https://mirror.example.com/Cealing-Host.json",
                    hostsCount: 30,
                    alterCount: 60,
                    changed: true
                )
                return try? JSONEncoder().encode(response)
            }
        )

        let outcome = await manager.syncUpstreamRules()
        guard case let .syncedLive(meta, changed) = outcome else {
            return XCTFail("Expected .syncedLive, got \(outcome)")
        }
        XCTAssertTrue(changed)
        XCTAssertEqual(meta.sourceURL, "https://mirror.example.com/Cealing-Host.json")
        XCTAssertEqual(meta.hostsCount, 30)
        XCTAssertEqual(meta.alterCount, 60)
        XCTAssertFalse(manager.hasPendingConfigChanges)
        XCTAssertNil(manager.liveReloadNotice)
        XCTAssertEqual(RuleSyncMetadata.load(from: defaults)?.hostsCount, 30)
    }

    func testDisconnectedRuleEditSyncAndResetFallbackToLocalHandlers() async throws {
        let suiteName = "com.xihale.snirect.tests.offline.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            autoInitialize: false,
            initialVPNStatus: .disconnected,
            initialSettings: SnirectSettings(),
            settingsDefaults: defaults,
            localReloadRulesHandler: { _ in
                RuleReloadResult(ok: true, matchDomains: ["example.com"])
            },
            localSyncRulesHandler: { _ in
                RuleSyncResult(
                    ok: true,
                    sourceURL: "https://offline.example.com/rules.json",
                    hostsCount: 15,
                    alterCount: 20,
                    changed: true,
                    matchDomains: ["example.com"]
                )
            },
            localResetUpstreamRulesHandler: {
                RuleReloadResult(ok: true, matchDomains: ["example.com"])
            }
        )

        let editOutcome = await manager.saveRuleSettingsAndReload { s in
            s.excludeDomains = ["offline.example.com"]
        }
        XCTAssertEqual(editOutcome, .savedOffline)
        XCTAssertFalse(manager.hasPendingConfigChanges)

        let syncOutcome = await manager.syncUpstreamRules()
        guard case let .syncedOffline(meta, _) = syncOutcome else {
            return XCTFail("Expected .syncedOffline, got \(syncOutcome)")
        }
        XCTAssertEqual(meta.hostsCount, 15)
        XCTAssertEqual(manager.ruleSyncMetadata?.alterCount, 20)

        let resetOutcome = await manager.resetUpstreamRules()
        XCTAssertEqual(resetOutcome, .savedOffline)
        XCTAssertNil(manager.ruleSyncMetadata)
        XCTAssertNil(RuleSyncMetadata.load(from: defaults))
    }
}
