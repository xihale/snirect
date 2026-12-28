import Foundation
import NetworkExtension
import SnirectCore
import XCTest
@testable import Snirect

@MainActor
private final class MockTunnelManagerController: TunnelManagerControlling {
    enum Event: Equatable {
        case save(isOnDemandEnabled: Bool, ruleCount: Int)
        case load
        case start
        case stop
    }

    var isOnDemandEnabled: Bool = false
    var onDemandRules: [NEOnDemandRule]? = nil
    var connectionStatus: NEVPNStatus = .disconnected
    var events: [Event] = []

    func savePreferences() async throws {
        events.append(.save(isOnDemandEnabled: isOnDemandEnabled, ruleCount: onDemandRules?.count ?? 0))
    }

    func loadPreferences() async throws {
        events.append(.load)
    }

    func startTunnel(options: [String: NSObject]?) throws {
        events.append(.start)
        connectionStatus = .connected
    }

    func stopTunnel() {
        events.append(.stop)
        connectionStatus = .disconnected
    }
}

@MainActor
final class VPNManagerOnDemandTests: XCTestCase {
    // MARK: - NEOnDemandRule Generation

    func testMakeOnDemandRulesDisabledReturnsEmpty() {
        let settings = SnirectSettings(
            onDemandEnabled: false,
            onDemandInterface: .any,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Home"]
        )
        XCTAssertTrue(VPNManager.makeOnDemandRules(for: settings).isEmpty)
    }

    func testMakeOnDemandRulesAnyInterface() {
        // any + any
        let anyAny = VPNManager.makeOnDemandRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .any,
            onDemandSSIDMode: .any
        ))
        XCTAssertEqual(anyAny.count, 1)
        XCTAssertTrue(anyAny[0] is NEOnDemandRuleConnect)
        XCTAssertEqual(anyAny[0].interfaceTypeMatch, .any)
        XCTAssertNil(anyAny[0].ssidMatch)

        // any + onlySpecific (non-empty)
        let anyOnly = VPNManager.makeOnDemandRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .any,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: ["Cafe", "Airport"]
        ))
        XCTAssertEqual(anyOnly.count, 3)
        XCTAssertTrue(anyOnly[0] is NEOnDemandRuleConnect)
        XCTAssertEqual(anyOnly[0].interfaceTypeMatch, .wiFi)
        XCTAssertEqual(anyOnly[0].ssidMatch, ["Cafe", "Airport"])
        XCTAssertTrue(anyOnly[1] is NEOnDemandRuleDisconnect)
        XCTAssertEqual(anyOnly[1].interfaceTypeMatch, .wiFi)
        XCTAssertNil(anyOnly[1].ssidMatch)
        XCTAssertTrue(anyOnly[2] is NEOnDemandRuleConnect)
        XCTAssertEqual(anyOnly[2].interfaceTypeMatch, .any)

        // any + onlySpecific (empty)
        let anyOnlyEmpty = VPNManager.makeOnDemandRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .any,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: []
        ))
        XCTAssertTrue(anyOnlyEmpty.isEmpty)

        // any + onlySpecific (only invalid/whitespace entries normalize to empty)
        let anyOnlyWhitespace = VPNManager.makeOnDemandRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .any,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: ["   ", "\t\n"]
        ))
        XCTAssertTrue(anyOnlyWhitespace.isEmpty)

        // any + exceptSpecific (non-empty)
        let anyExcept = VPNManager.makeOnDemandRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .any,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Home Wi-Fi"]
        ))
        XCTAssertEqual(anyExcept.count, 2)
        XCTAssertTrue(anyExcept[0] is NEOnDemandRuleDisconnect)
        XCTAssertEqual(anyExcept[0].interfaceTypeMatch, .wiFi)
        XCTAssertEqual(anyExcept[0].ssidMatch, ["Home Wi-Fi"])
        XCTAssertTrue(anyExcept[1] is NEOnDemandRuleConnect)
        XCTAssertEqual(anyExcept[1].interfaceTypeMatch, .any)

        // any + exceptSpecific (empty)
        let anyExceptEmpty = VPNManager.makeOnDemandRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .any,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: []
        ))
        XCTAssertEqual(anyExceptEmpty.count, 1)
        XCTAssertTrue(anyExceptEmpty[0] is NEOnDemandRuleConnect)
        XCTAssertEqual(anyExceptEmpty[0].interfaceTypeMatch, .any)
    }

    func testMakeOnDemandRulesWiFiOnlyInterface() {
        // wifiOnly + any
        let wifiAny = VPNManager.makeOnDemandRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .any
        ))
        XCTAssertEqual(wifiAny.count, 2)
        XCTAssertTrue(wifiAny[0] is NEOnDemandRuleConnect)
        XCTAssertEqual(wifiAny[0].interfaceTypeMatch, .wiFi)
        XCTAssertTrue(wifiAny[1] is NEOnDemandRuleDisconnect)
        XCTAssertEqual(wifiAny[1].interfaceTypeMatch, .cellular)

        // wifiOnly + onlySpecific (non-empty)
        let wifiOnly = VPNManager.makeOnDemandRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: ["Office"]
        ))
        XCTAssertEqual(wifiOnly.count, 3)
        XCTAssertTrue(wifiOnly[0] is NEOnDemandRuleConnect)
        XCTAssertEqual(wifiOnly[0].interfaceTypeMatch, .wiFi)
        XCTAssertEqual(wifiOnly[0].ssidMatch, ["Office"])
        XCTAssertTrue(wifiOnly[1] is NEOnDemandRuleDisconnect)
        XCTAssertEqual(wifiOnly[1].interfaceTypeMatch, .wiFi)
        XCTAssertNil(wifiOnly[1].ssidMatch)
        XCTAssertTrue(wifiOnly[2] is NEOnDemandRuleDisconnect)
        XCTAssertEqual(wifiOnly[2].interfaceTypeMatch, .cellular)

        // wifiOnly + onlySpecific (empty)
        let wifiOnlyEmpty = VPNManager.makeOnDemandRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: []
        ))
        XCTAssertTrue(wifiOnlyEmpty.isEmpty)

        // wifiOnly + onlySpecific (only invalid/whitespace entries normalize to empty)
        let wifiOnlyWhitespace = VPNManager.makeOnDemandRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: ["   ", ""]
        ))
        XCTAssertTrue(wifiOnlyWhitespace.isEmpty)

        // wifiOnly + exceptSpecific (non-empty)
        let wifiExcept = VPNManager.makeOnDemandRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Home"]
        ))
        XCTAssertEqual(wifiExcept.count, 3)
        XCTAssertTrue(wifiExcept[0] is NEOnDemandRuleDisconnect)
        XCTAssertEqual(wifiExcept[0].interfaceTypeMatch, .wiFi)
        XCTAssertEqual(wifiExcept[0].ssidMatch, ["Home"])
        XCTAssertTrue(wifiExcept[1] is NEOnDemandRuleConnect)
        XCTAssertEqual(wifiExcept[1].interfaceTypeMatch, .wiFi)
        XCTAssertTrue(wifiExcept[2] is NEOnDemandRuleDisconnect)
        XCTAssertEqual(wifiExcept[2].interfaceTypeMatch, .cellular)

        // wifiOnly + exceptSpecific (empty)
        let wifiExceptEmpty = VPNManager.makeOnDemandRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: []
        ))
        XCTAssertEqual(wifiExceptEmpty.count, 2)
        XCTAssertTrue(wifiExceptEmpty[0] is NEOnDemandRuleConnect)
        XCTAssertEqual(wifiExceptEmpty[0].interfaceTypeMatch, .wiFi)
        XCTAssertTrue(wifiExceptEmpty[1] is NEOnDemandRuleDisconnect)
        XCTAssertEqual(wifiExceptEmpty[1].interfaceTypeMatch, .cellular)
    }

    func testMakeOnDemandRulesCellularOnlyInterface() {
        for mode in OnDemandSSIDMode.allCases {
            let rules = VPNManager.makeOnDemandRules(for: SnirectSettings(
                onDemandEnabled: true,
                onDemandInterface: .cellularOnly,
                onDemandSSIDMode: mode,
                onDemandSSIDs: ["Home"]
            ))
            XCTAssertEqual(rules.count, 2, "Unexpected rule count for cellularOnly + \(mode)")
            XCTAssertTrue(rules[0] is NEOnDemandRuleConnect)
            XCTAssertEqual(rules[0].interfaceTypeMatch, .cellular)
            XCTAssertTrue(rules[1] is NEOnDemandRuleDisconnect)
            XCTAssertEqual(rules[1].interfaceTypeMatch, .wiFi)
        }
    }

    // MARK: - Disconnect Suspension & Connect Restoration

    func testExplicitDisconnectDisablesOnDemandBeforeStoppingAndConnectRestoresIt() async {
        let mock = MockTunnelManagerController()
        let initialSettings = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .any,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Home Wi-Fi"]
        )

        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            caTrustEvaluator: { .trusted },
            autoInitialize: false,
            initialSettings: initialSettings,
            tunnelManagerProvider: { mock },
            existingTunnelManager: mock
        )

        // 1. User connects -> enables On Demand and saves before starting.
        await manager.performSetVPNEnabled(true)
        XCTAssertTrue(mock.isOnDemandEnabled)
        XCTAssertEqual(mock.onDemandRules?.count, 2)
        XCTAssertEqual(mock.events, [
            .save(isOnDemandEnabled: true, ruleCount: 2),
            .load,
            .start,
        ])

        // 2. User explicitly disconnects -> disables On Demand and saves BEFORE stopTunnel().
        mock.events.removeAll()
        await manager.performSetVPNEnabled(false)
        XCTAssertFalse(mock.isOnDemandEnabled)
        XCTAssertEqual(mock.events, [
            .save(isOnDemandEnabled: false, ruleCount: 2),
            .load,
            .stop,
        ])

        // 3. User connects again -> restores On Demand from saved settings.
        mock.events.removeAll()
        await manager.performSetVPNEnabled(true)
        XCTAssertTrue(mock.isOnDemandEnabled)
        XCTAssertEqual(mock.events, [
            .save(isOnDemandEnabled: true, ruleCount: 2),
            .load,
            .start,
        ])
    }

    func testReconnectSuspendsOnDemandBeforeStopAndRestoresBeforeStart() async {
        let mock = MockTunnelManagerController()
        mock.connectionStatus = .connected
        mock.isOnDemandEnabled = true

        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            caTrustEvaluator: { .trusted },
            autoInitialize: false,
            initialSettings: SnirectSettings(onDemandEnabled: true, onDemandInterface: .wifiOnly),
            tunnelManagerProvider: { mock },
            existingTunnelManager: mock
        )

        await manager.performReconnect()

        XCTAssertTrue(mock.isOnDemandEnabled)
        XCTAssertEqual(mock.events, [
            .save(isOnDemandEnabled: false, ruleCount: 2),
            .load,
            .stop,
            .save(isOnDemandEnabled: true, ruleCount: 2),
            .load,
            .start,
        ])
    }

    func testSyncOnDemandPreferencesRespectsCATrustGuard() async {
        let mock = MockTunnelManagerController()
        let manager = VPNManager(
            initialCATrustStatus: .untrusted,
            caTrustEvaluator: { .untrusted },
            autoInitialize: false,
            initialSettings: SnirectSettings(onDemandEnabled: true, onDemandInterface: .any),
            existingTunnelManager: mock
        )

        await manager.syncOnDemandPreferences(enableIfPreviouslySuspended: true)

        XCTAssertFalse(mock.isOnDemandEnabled)
        XCTAssertEqual(mock.onDemandRules?.count, 1)
    }

    func testEmptyOnlySpecificAllowlistPausesAndResumesWithoutDisconnecting() async throws {
        let suiteName = "VPNManagerOnDemandTests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let initialSettings = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .any
        )
        let mock = MockTunnelManagerController()
        mock.connectionStatus = .connected
        mock.isOnDemandEnabled = true
        mock.onDemandRules = OnDemandRules.makeRules(for: initialSettings)

        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            caTrustEvaluator: { .trusted },
            autoInitialize: false,
            initialVPNStatus: .connected,
            initialSettings: initialSettings,
            settingsDefaults: defaults,
            tunnelManagerProvider: { mock },
            existingTunnelManager: mock
        )

        // 1. Switching to onlySpecific with zero SSIDs pauses On Demand without stopping the tunnel.
        manager.updateSettings { $0.onDemandSSIDMode = .onlySpecific }
        await manager.waitForPendingOnDemandSync()
        XCTAssertFalse(mock.isOnDemandEnabled)
        XCTAssertEqual(mock.onDemandRules?.count, 0)
        XCTAssertEqual(mock.connectionStatus, .connected)
        XCTAssertEqual(mock.events, [
            .save(isOnDemandEnabled: false, ruleCount: 0),
            .load,
        ])

        // 2. Adding the first valid SSID while connected resumes On Demand automatically.
        mock.events.removeAll()
        manager.updateSettings { $0.onDemandSSIDs.append("Office") }
        await manager.waitForPendingOnDemandSync()
        XCTAssertTrue(mock.isOnDemandEnabled)
        XCTAssertEqual(mock.onDemandRules?.count, 3)
        XCTAssertEqual(mock.connectionStatus, .connected)
        XCTAssertEqual(mock.events, [
            .save(isOnDemandEnabled: true, ruleCount: 3),
            .load,
        ])

        // 3. Deleting the final SSID pauses On Demand again without disconnecting.
        mock.events.removeAll()
        manager.updateSettings { $0.onDemandSSIDs.removeAll() }
        await manager.waitForPendingOnDemandSync()
        XCTAssertFalse(mock.isOnDemandEnabled)
        XCTAssertEqual(mock.onDemandRules?.count, 0)
        XCTAssertEqual(mock.connectionStatus, .connected)
        XCTAssertEqual(mock.events, [
            .save(isOnDemandEnabled: false, ruleCount: 0),
            .load,
        ])
    }

    func testManualConnectWithEmptyOnlySpecificAllowlistKeepsOnDemandPaused() async {
        let mock = MockTunnelManagerController()
        mock.connectionStatus = .disconnected
        mock.isOnDemandEnabled = false
        mock.onDemandRules = nil

        let settings = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: []
        )
        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            caTrustEvaluator: { .trusted },
            autoInitialize: false,
            initialSettings: settings,
            tunnelManagerProvider: { mock },
            existingTunnelManager: mock
        )

        await manager.performSetVPNEnabled(true)
        XCTAssertFalse(mock.isOnDemandEnabled)
        XCTAssertEqual(mock.onDemandRules?.count ?? 0, 0)
        XCTAssertEqual(mock.connectionStatus, .connected)
        XCTAssertEqual(mock.events, [.start])
    }

    func testAddingFirstSSIDWhileDisconnectedPreservesManualDisconnectSuspension() async throws {
        let suiteName = "VPNManagerOnDemandTests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let mock = MockTunnelManagerController()
        mock.connectionStatus = .disconnected
        mock.isOnDemandEnabled = false
        mock.onDemandRules = []

        let settings = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: []
        )
        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            caTrustEvaluator: { .trusted },
            autoInitialize: false,
            initialVPNStatus: .disconnected,
            initialSettings: settings,
            settingsDefaults: defaults,
            tunnelManagerProvider: { mock },
            existingTunnelManager: mock
        )

        manager.updateSettings { $0.onDemandSSIDs.append("Office") }
        await manager.waitForPendingOnDemandSync()
        XCTAssertFalse(mock.isOnDemandEnabled)
        XCTAssertEqual(mock.onDemandRules?.count, 3)
        XCTAssertEqual(mock.events, [
            .save(isOnDemandEnabled: false, ruleCount: 3),
            .load,
        ])
    }

    // MARK: - Preference Write Guards

    func testConnectAndDisconnectSkipPreferenceWritesWhenUnchanged() async {
        let mock = MockTunnelManagerController()
        mock.isOnDemandEnabled = false
        mock.onDemandRules = nil
        mock.connectionStatus = .disconnected

        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            caTrustEvaluator: { .trusted },
            autoInitialize: false,
            initialSettings: SnirectSettings(onDemandEnabled: false),
            tunnelManagerProvider: { mock },
            existingTunnelManager: mock
        )

        // 1. Connect with On Demand already disabled and empty/nil rules -> 0 saves, 0 loads
        await manager.performSetVPNEnabled(true)
        XCTAssertEqual(mock.events, [.start])

        // 2. Disconnect with On Demand already disabled -> 0 saves, 0 loads
        mock.events.removeAll()
        await manager.performSetVPNEnabled(false)
        XCTAssertEqual(mock.events, [.stop])

        // 3. Connect when On Demand is enabled and profile already matches -> 0 saves, 0 loads
        let enabledSettings = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Home Wi-Fi"]
        )
        let matchingMock = MockTunnelManagerController()
        matchingMock.isOnDemandEnabled = true
        matchingMock.onDemandRules = OnDemandRules.makeRules(for: enabledSettings)
        matchingMock.connectionStatus = .disconnected

        let enabledManager = VPNManager(
            initialCATrustStatus: .trusted,
            caTrustEvaluator: { .trusted },
            autoInitialize: false,
            initialSettings: enabledSettings,
            tunnelManagerProvider: { matchingMock },
            existingTunnelManager: matchingMock
        )

        await enabledManager.performSetVPNEnabled(true)
        XCTAssertEqual(matchingMock.events, [.start])
    }

    func testReconnectSkipsPreferenceWritesWhenOnDemandIsDisabled() async {
        let mock = MockTunnelManagerController()
        mock.connectionStatus = .connected
        mock.isOnDemandEnabled = false
        mock.onDemandRules = []

        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            caTrustEvaluator: { .trusted },
            autoInitialize: false,
            initialSettings: SnirectSettings(onDemandEnabled: false),
            tunnelManagerProvider: { mock },
            existingTunnelManager: mock
        )

        await manager.performReconnect()

        XCTAssertFalse(mock.isOnDemandEnabled)
        XCTAssertEqual(mock.events, [.stop, .start])
    }

    func testSyncOnDemandPreferencesSkipsWritesWhenUnchangedAndSavesWhenChanged() async {
        let initialSettings = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .any,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Home Wi-Fi"]
        )
        let mock = MockTunnelManagerController()
        mock.isOnDemandEnabled = true
        mock.onDemandRules = OnDemandRules.makeRules(for: initialSettings)

        let manager = VPNManager(
            initialCATrustStatus: .trusted,
            caTrustEvaluator: { .trusted },
            autoInitialize: false,
            initialVPNStatus: .connected,
            initialSettings: initialSettings,
            existingTunnelManager: mock
        )

        // Unchanged -> 0 saves, 0 loads
        await manager.syncOnDemandPreferences(enableIfPreviouslySuspended: false)
        XCTAssertTrue(mock.events.isEmpty)

        // Change SSID list -> saves and loads
        let updatedSettings = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .any,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Office Wi-Fi"]
        )
        let updatedManager = VPNManager(
            initialCATrustStatus: .trusted,
            caTrustEvaluator: { .trusted },
            autoInitialize: false,
            initialVPNStatus: .connected,
            initialSettings: updatedSettings,
            existingTunnelManager: mock
        )
        await updatedManager.syncOnDemandPreferences(enableIfPreviouslySuspended: false)
        XCTAssertEqual(mock.events, [
            .save(isOnDemandEnabled: true, ruleCount: 2),
            .load,
        ])

        // Re-running after sync -> 0 saves, 0 loads
        mock.events.removeAll()
        await updatedManager.syncOnDemandPreferences(enableIfPreviouslySuspended: false)
        XCTAssertTrue(mock.events.isEmpty)
    }

    func testApplyProfileConfigurationDiffsAllProfileFields() {
        let rules = OnDemandRules.makeRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly
        ))

        // 1. New profile always initializes all fields and requires save
        let newManager = NETunnelProviderManager()
        let newNeedsSave = VPNManager.applyProfileConfiguration(
            to: newManager,
            isNewProfile: true,
            onDemandEnabled: true,
            onDemandRules: rules
        )
        XCTAssertTrue(newNeedsSave)
        let createdProto = newManager.protocolConfiguration as? NETunnelProviderProtocol
        XCTAssertEqual(createdProto?.providerBundleIdentifier, SnirectConstants.tunnelBundleID)
        XCTAssertEqual(createdProto?.serverAddress, "198.18.0.2")
        XCTAssertEqual(newManager.localizedDescription, "Snirect")
        XCTAssertTrue(newManager.isEnabled)
        XCTAssertTrue(newManager.isOnDemandEnabled)
        XCTAssertTrue(OnDemandRules.rulesEqual(newManager.onDemandRules, rules))

        // 2. Existing matching profile skips protocol reallocation and returns false
        let existingProto = newManager.protocolConfiguration
        let unchangedNeedsSave = VPNManager.applyProfileConfiguration(
            to: newManager,
            isNewProfile: false,
            onDemandEnabled: true,
            onDemandRules: rules
        )
        XCTAssertFalse(unchangedNeedsSave)
        XCTAssertTrue(newManager.protocolConfiguration === existingProto)

        // 3. Mutating providerBundleIdentifier triggers update
        (newManager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier = "com.example.other"
        XCTAssertTrue(VPNManager.applyProfileConfiguration(
            to: newManager,
            isNewProfile: false,
            onDemandEnabled: true,
            onDemandRules: rules
        ))
        XCTAssertEqual(
            (newManager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier,
            SnirectConstants.tunnelBundleID
        )

        // 4. Mutating serverAddress triggers update
        (newManager.protocolConfiguration as? NETunnelProviderProtocol)?.serverAddress = "10.0.0.1"
        XCTAssertTrue(VPNManager.applyProfileConfiguration(
            to: newManager,
            isNewProfile: false,
            onDemandEnabled: true,
            onDemandRules: rules
        ))
        XCTAssertEqual((newManager.protocolConfiguration as? NETunnelProviderProtocol)?.serverAddress, "198.18.0.2")

        // 5. Mutating localizedDescription triggers update
        newManager.localizedDescription = "Other"
        XCTAssertTrue(VPNManager.applyProfileConfiguration(
            to: newManager,
            isNewProfile: false,
            onDemandEnabled: true,
            onDemandRules: rules
        ))
        XCTAssertEqual(newManager.localizedDescription, "Snirect")

        // 6. Mutating isEnabled triggers update
        newManager.isEnabled = false
        XCTAssertTrue(VPNManager.applyProfileConfiguration(
            to: newManager,
            isNewProfile: false,
            onDemandEnabled: true,
            onDemandRules: rules
        ))
        XCTAssertTrue(newManager.isEnabled)

        // 7. Mutating isOnDemandEnabled triggers update
        newManager.isOnDemandEnabled = false
        XCTAssertTrue(VPNManager.applyProfileConfiguration(
            to: newManager,
            isNewProfile: false,
            onDemandEnabled: true,
            onDemandRules: rules
        ))
        XCTAssertTrue(newManager.isOnDemandEnabled)

        // 8. Mutating onDemandRules triggers update
        newManager.onDemandRules = []
        XCTAssertTrue(VPNManager.applyProfileConfiguration(
            to: newManager,
            isNewProfile: false,
            onDemandEnabled: true,
            onDemandRules: rules
        ))
        XCTAssertTrue(OnDemandRules.rulesEqual(newManager.onDemandRules, rules))
    }
}
