import Foundation
import NetworkExtension
@testable import SnirectCore
import XCTest

private final class MockTunnelManagerClient: TunnelManagerClient, @unchecked Sendable {
    private let lock = NSLock()
    var status: TunnelConnectionState?
    var startCount = 0
    var stopCount = 0
    var lastStartedSettings: SnirectSettings?
    var startError: Error?

    init(status: TunnelConnectionState?) {
        self.status = status
    }

    func currentStatus() async throws -> TunnelConnectionState? {
        lock.withLock { status }
    }

    func startTunnel(settings: SnirectSettings) async throws -> TunnelConnectionState {
        try lock.withLock {
            if let startError {
                throw startError
            }
            guard status != nil else {
                throw TunnelControlError.vpnNotConfigured
            }
            startCount += 1
            lastStartedSettings = settings
            status = .connecting
            return .connecting
        }
    }

    func stopTunnel() async throws -> TunnelConnectionState {
        lock.withLock {
            stopCount += 1
            status = .disconnected
            return .disconnected
        }
    }
}

private final class ReloadCounter: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var count = 0

    func increment() {
        lock.withLock { count += 1 }
    }
}

private final class LockedFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false

    var value: Bool {
        lock.withLock { flag }
    }

    func setTrue() {
        lock.withLock { flag = true }
    }
}

final class TunnelControllerTests: XCTestCase {
    func testStartBlocksWhenCANotGenerated() async {
        let client = MockTunnelManagerClient(status: .disconnected)
        let reloads = ReloadCounter()
        let controller = TunnelController(
            client: client,
            caTrustEvaluator: { .notGenerated },
            controlReloader: { reloads.increment() }
        )

        do {
            _ = try await controller.start()
            XCTFail("Expected caNotGenerated error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .caNotGenerated)
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        XCTAssertEqual(client.startCount, 0)
        XCTAssertEqual(reloads.count, 1)
    }

    func testStartBlocksWhenCAUntrusted() async {
        let client = MockTunnelManagerClient(status: .disconnected)
        let reloads = ReloadCounter()
        let controller = TunnelController(
            client: client,
            caTrustEvaluator: { .untrusted },
            controlReloader: { reloads.increment() }
        )

        do {
            _ = try await controller.start()
            XCTFail("Expected caUntrusted error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .caUntrusted)
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        XCTAssertEqual(client.startCount, 0)
        XCTAssertEqual(reloads.count, 1)
    }

    func testStartOffloadsCATrustEvaluationOffCooperativeThreadPool() async throws {
        let client = MockTunnelManagerClient(status: .disconnected)
        let reloads = ReloadCounter()
        let queueCheck = ReloadCounter()
        let onDedicatedQueue = LockedFlag()

        let controller = TunnelController(
            client: client,
            caTrustEvaluator: {
                queueCheck.increment()
                if DispatchQueue.getSpecific(key: TunnelController.caTrustQueueSpecificKey) == true {
                    onDedicatedQueue.setTrue()
                }
                return .trusted
            },
            controlReloader: { reloads.increment() }
        )

        let state = try await controller.start()
        XCTAssertEqual(state, .connecting)
        XCTAssertEqual(queueCheck.count, 1)
        XCTAssertTrue(onDedicatedQueue.value)
        XCTAssertEqual(client.startCount, 1)
        XCTAssertEqual(reloads.count, 1)

        // Verify .caNotGenerated and .caUntrusted still propagate from the offloaded queue.
        let notGeneratedOnQueue = LockedFlag()
        let notGeneratedController = TunnelController(
            client: MockTunnelManagerClient(status: .disconnected),
            caTrustEvaluator: {
                if DispatchQueue.getSpecific(key: TunnelController.caTrustQueueSpecificKey) == true {
                    notGeneratedOnQueue.setTrue()
                }
                return .notGenerated
            },
            controlReloader: {}
        )
        do {
            _ = try await notGeneratedController.start()
            XCTFail("Expected caNotGenerated error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .caNotGenerated)
        }
        XCTAssertTrue(notGeneratedOnQueue.value)

        let untrustedOnQueue = LockedFlag()
        let untrustedController = TunnelController(
            client: MockTunnelManagerClient(status: .disconnected),
            caTrustEvaluator: {
                if DispatchQueue.getSpecific(key: TunnelController.caTrustQueueSpecificKey) == true {
                    untrustedOnQueue.setTrue()
                }
                return .untrusted
            },
            controlReloader: {}
        )
        do {
            _ = try await untrustedController.start()
            XCTFail("Expected caUntrusted error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .caUntrusted)
        }
        XCTAssertTrue(untrustedOnQueue.value)
    }

    func testStartFailsWhenVPNProfileNotConfigured() async {
        let client = MockTunnelManagerClient(status: nil)
        let reloads = ReloadCounter()
        let controller = TunnelController(
            client: client,
            caTrustEvaluator: { .trusted },
            controlReloader: { reloads.increment() }
        )

        do {
            _ = try await controller.start()
            XCTFail("Expected vpnNotConfigured error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .vpnNotConfigured)
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        XCTAssertEqual(client.startCount, 0)
        XCTAssertEqual(reloads.count, 1)
    }

    func testStartSucceedsWhenTrustedAndConfigured() async throws {
        let client = MockTunnelManagerClient(status: .disconnected)
        let reloads = ReloadCounter()
        var customSettings = SnirectSettings()
        customSettings.ipv6 = true

        let controller = TunnelController(
            client: client,
            caTrustEvaluator: { .trusted },
            settingsLoader: { customSettings },
            controlReloader: { reloads.increment() }
        )

        let state = try await controller.start()
        XCTAssertEqual(state, .connecting)
        XCTAssertEqual(client.startCount, 1)
        XCTAssertEqual(client.lastStartedSettings, customSettings)
        XCTAssertEqual(reloads.count, 1)
    }

    func testStartIsIdempotentWhenAlreadyConnected() async throws {
        let client = MockTunnelManagerClient(status: .connected)
        let reloads = ReloadCounter()
        let controller = TunnelController(
            client: client,
            caTrustEvaluator: { .untrusted },
            controlReloader: { reloads.increment() }
        )

        let state = try await controller.start()
        XCTAssertEqual(state, .connected)
        XCTAssertEqual(client.startCount, 0)
        XCTAssertEqual(reloads.count, 1)
    }

    func testStopNeverBlockedByUntrustedCA() async throws {
        let client = MockTunnelManagerClient(status: .connected)
        let reloads = ReloadCounter()
        let controller = TunnelController(
            client: client,
            caTrustEvaluator: { .untrusted },
            controlReloader: { reloads.increment() }
        )

        let state = try await controller.stop()
        XCTAssertEqual(state, .disconnected)
        XCTAssertEqual(client.stopCount, 1)
        XCTAssertEqual(reloads.count, 1)
    }

    func testToggleStartsWhenDisconnectedAndStopsWhenConnected() async throws {
        let client = MockTunnelManagerClient(status: .disconnected)
        let reloads = ReloadCounter()
        let controller = TunnelController(
            client: client,
            caTrustEvaluator: { .trusted },
            controlReloader: { reloads.increment() }
        )

        let afterStart = try await controller.toggle()
        XCTAssertEqual(afterStart, .connecting)
        XCTAssertEqual(client.startCount, 1)

        client.status = .connected
        let afterStop = try await controller.toggle()
        XCTAssertEqual(afterStop, .disconnected)
        XCTAssertEqual(client.stopCount, 1)
        XCTAssertEqual(reloads.count, 2)
    }

    func testVPNStatusMapping() {
        XCTAssertEqual(TunnelConnectionState(vpnStatus: .connected), .connected)
        XCTAssertEqual(TunnelConnectionState(vpnStatus: .connecting), .connecting)
        XCTAssertEqual(TunnelConnectionState(vpnStatus: .reasserting), .reasserting)
        XCTAssertEqual(TunnelConnectionState(vpnStatus: .disconnecting), .disconnecting)
        XCTAssertEqual(TunnelConnectionState(vpnStatus: .disconnected), .disconnected)
        XCTAssertEqual(TunnelConnectionState(vpnStatus: .invalid), .disconnected)

        XCTAssertTrue(TunnelConnectionState.connected.isActive)
        XCTAssertTrue(TunnelConnectionState.connecting.isActive)
        XCTAssertTrue(TunnelConnectionState.reasserting.isActive)
        XCTAssertFalse(TunnelConnectionState.disconnecting.isActive)
        XCTAssertFalse(TunnelConnectionState.disconnected.isActive)
    }

    // MARK: - NETunnelProviderManagerClient On Demand Lifecycle

    func testStopTunnelSuspendsOnDemandAndPersistsBeforeStopping() async throws {
        let initialSettings = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .any,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Home Wi-Fi"]
        )
        let adapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: true,
            onDemandRules: OnDemandRules.makeRules(for: initialSettings),
            connectionStatus: .connected
        )
        let client = NETunnelProviderManagerClient(managerLoader: { adapter })

        let state = try await client.stopTunnel()

        XCTAssertEqual(state, .disconnected)
        XCTAssertFalse(adapter.isOnDemandEnabled)
        XCTAssertEqual(adapter.onDemandRules?.count, 2)
        XCTAssertEqual(adapter.events, [
            .save(isEnabled: true, isOnDemandEnabled: false, ruleCount: 2),
            .load,
            .stop,
        ])
    }

    func testStopTunnelSuspendsOnDemandEvenWhenAlreadyDisconnected() async throws {
        let adapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: true,
            onDemandRules: OnDemandRules.makeRules(for: SnirectSettings(onDemandEnabled: true)),
            connectionStatus: .disconnected
        )
        let client = NETunnelProviderManagerClient(managerLoader: { adapter })

        let state = try await client.stopTunnel()

        XCTAssertEqual(state, .disconnected)
        XCTAssertFalse(adapter.isOnDemandEnabled)
        XCTAssertEqual(adapter.events, [
            .save(isEnabled: true, isOnDemandEnabled: false, ruleCount: 1),
            .load,
        ])
    }

    func testStopTunnelSkipsPreferenceWritesWhenOnDemandAlreadyDisabled() async throws {
        let activeAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: false,
            connectionStatus: .connected
        )
        let activeClient = NETunnelProviderManagerClient(managerLoader: { activeAdapter })

        let activeResult = try await activeClient.stopTunnel()
        XCTAssertEqual(activeResult, .disconnected)
        XCTAssertEqual(activeAdapter.events, [.stop])

        let disconnectedAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: false,
            connectionStatus: .disconnected
        )
        let disconnectedClient = NETunnelProviderManagerClient(managerLoader: { disconnectedAdapter })

        let disconnectedResult = try await disconnectedClient.stopTunnel()
        XCTAssertEqual(disconnectedResult, .disconnected)
        XCTAssertTrue(disconnectedAdapter.events.isEmpty)
    }

    func testStartTunnelRestoresOnDemandRulesAndEnablesProfileBeforeStarting() async throws {
        let settings = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Home Wi-Fi"]
        )
        let adapter = MockTunnelProviderManagerAdapter(
            isEnabled: false,
            isOnDemandEnabled: false,
            onDemandRules: nil,
            connectionStatus: .disconnected
        )
        let client = NETunnelProviderManagerClient(managerLoader: { adapter })

        let state = try await client.startTunnel(settings: settings)

        XCTAssertEqual(state, .connecting)
        XCTAssertTrue(adapter.isEnabled)
        XCTAssertTrue(adapter.isOnDemandEnabled)
        XCTAssertEqual(adapter.onDemandRules?.count, 3)
        XCTAssertEqual(adapter.events, [
            .save(isEnabled: true, isOnDemandEnabled: true, ruleCount: 3),
            .load,
            .start(configJSON: settings.toConfigJSON()),
        ])
    }

    func testStartTunnelDisablesOnDemandWhenSettingIsOff() async throws {
        let settings = SnirectSettings(onDemandEnabled: false)
        let adapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: true,
            onDemandRules: OnDemandRules.makeRules(for: SnirectSettings(onDemandEnabled: true)),
            connectionStatus: .disconnected
        )
        let client = NETunnelProviderManagerClient(managerLoader: { adapter })

        let state = try await client.startTunnel(settings: settings)

        XCTAssertEqual(state, .connecting)
        XCTAssertTrue(adapter.isEnabled)
        XCTAssertFalse(adapter.isOnDemandEnabled)
        XCTAssertEqual(adapter.onDemandRules?.count, 0)
        XCTAssertEqual(adapter.events, [
            .save(isEnabled: true, isOnDemandEnabled: false, ruleCount: 0),
            .load,
            .start(configJSON: settings.toConfigJSON()),
        ])
    }

    func testStartTunnelIsNoOpWhenAlreadyActiveAndFailsWhenNotConfigured() async throws {
        let activeAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: false,
            connectionStatus: .connected
        )
        let activeClient = NETunnelProviderManagerClient(managerLoader: { activeAdapter })
        let state = try await activeClient.startTunnel(settings: SnirectSettings(onDemandEnabled: true))
        XCTAssertEqual(state, .connected)
        XCTAssertTrue(activeAdapter.events.isEmpty)

        let unconfiguredClient = NETunnelProviderManagerClient(managerLoader: { nil })
        do {
            _ = try await unconfiguredClient.startTunnel(settings: SnirectSettings())
            XCTFail("Expected vpnNotConfigured error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .vpnNotConfigured)
        }
    }

    func testStopTunnelPropagatesSaveAndLoadErrorsWithoutStopping() async {
        let saveErr = NSError(domain: "SnirectTest", code: 1, userInfo: [NSLocalizedDescriptionKey: "save failed"])
        let saveAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: true,
            connectionStatus: .connected,
            saveError: saveErr
        )
        let saveClient = NETunnelProviderManagerClient(managerLoader: { saveAdapter })

        do {
            _ = try await saveClient.stopTunnel()
            XCTFail("Expected loadFailed error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .loadFailed("save failed"))
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
        XCTAssertTrue(saveAdapter.events.isEmpty)

        let loadErr = NSError(domain: "SnirectTest", code: 2, userInfo: [NSLocalizedDescriptionKey: "load failed"])
        let loadAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: true,
            connectionStatus: .connected,
            loadError: loadErr
        )
        let loadClient = NETunnelProviderManagerClient(managerLoader: { loadAdapter })

        do {
            _ = try await loadClient.stopTunnel()
            XCTFail("Expected loadFailed error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .loadFailed("load failed"))
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
        XCTAssertEqual(loadAdapter.events, [
            .save(isEnabled: true, isOnDemandEnabled: false, ruleCount: 0),
        ])
    }

    func testStartTunnelPropagatesPreferenceAndStartErrors() async {
        let saveErr = NSError(domain: "SnirectTest", code: 3, userInfo: [NSLocalizedDescriptionKey: "save failed"])
        let saveAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: false,
            connectionStatus: .disconnected,
            saveError: saveErr
        )
        let saveClient = NETunnelProviderManagerClient(managerLoader: { saveAdapter })

        do {
            _ = try await saveClient.startTunnel(settings: SnirectSettings(onDemandEnabled: true))
            XCTFail("Expected loadFailed error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .loadFailed("save failed"))
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
        XCTAssertTrue(saveAdapter.events.isEmpty)

        let startErr = NSError(domain: "SnirectTest", code: 4, userInfo: [NSLocalizedDescriptionKey: "start failed"])
        let startAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: false,
            connectionStatus: .disconnected,
            startError: startErr
        )
        let startClient = NETunnelProviderManagerClient(managerLoader: { startAdapter })

        do {
            _ = try await startClient.startTunnel(settings: SnirectSettings(onDemandEnabled: true))
            XCTFail("Expected startFailed error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .startFailed("start failed"))
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
        XCTAssertEqual(startAdapter.events, [
            .save(isEnabled: true, isOnDemandEnabled: true, ruleCount: 1),
            .load,
        ])
    }

    func testExternalStartDoesNotEnableOnDemandWhenCAIsUntrusted() async {
        let adapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: false,
            connectionStatus: .disconnected
        )
        let client = NETunnelProviderManagerClient(managerLoader: { adapter })
        let controller = TunnelController(
            client: client,
            caTrustEvaluator: { .untrusted },
            settingsLoader: { SnirectSettings(onDemandEnabled: true) },
            controlReloader: {}
        )

        do {
            _ = try await controller.start()
            XCTFail("Expected caUntrusted error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .caUntrusted)
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        XCTAssertFalse(adapter.isOnDemandEnabled)
        XCTAssertTrue(adapter.events.isEmpty)
    }

    // MARK: - OnDemandRules

    func testOnDemandRulesOutput() {
        let disabled = OnDemandRules.makeRules(for: SnirectSettings(
            onDemandEnabled: false,
            onDemandInterface: .any,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Home"]
        ))
        XCTAssertTrue(disabled.isEmpty)

        let anyDefault = OnDemandRules.makeRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .any,
            onDemandSSIDMode: .any
        ))
        XCTAssertEqual(anyDefault.count, 1)
        XCTAssertTrue(anyDefault[0] is NEOnDemandRuleConnect)
        XCTAssertEqual(anyDefault[0].interfaceTypeMatch, .any)
        XCTAssertNil(anyDefault[0].ssidMatch)

        let anyOnly = OnDemandRules.makeRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .any,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: ["  Cafe  ", "Cafe", "Airport"]
        ))
        XCTAssertEqual(anyOnly.count, 3)
        XCTAssertTrue(anyOnly[0] is NEOnDemandRuleConnect)
        XCTAssertEqual(anyOnly[0].interfaceTypeMatch, .wiFi)
        XCTAssertEqual(anyOnly[0].ssidMatch, ["Cafe", "Airport"])
        XCTAssertTrue(anyOnly[1] is NEOnDemandRuleDisconnect)
        XCTAssertEqual(anyOnly[1].interfaceTypeMatch, .wiFi)
        XCTAssertTrue(anyOnly[2] is NEOnDemandRuleConnect)
        XCTAssertEqual(anyOnly[2].interfaceTypeMatch, .any)

        let wifiExcept = OnDemandRules.makeRules(for: SnirectSettings(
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

        let cellularOnly = OnDemandRules.makeRules(for: SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .cellularOnly,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: ["Office"]
        ))
        XCTAssertEqual(cellularOnly.count, 2)
        XCTAssertTrue(cellularOnly[0] is NEOnDemandRuleConnect)
        XCTAssertEqual(cellularOnly[0].interfaceTypeMatch, .cellular)
        XCTAssertTrue(cellularOnly[1] is NEOnDemandRuleDisconnect)
        XCTAssertEqual(cellularOnly[1].interfaceTypeMatch, .wiFi)
    }

    func testOnDemandRulesEqualityComparison() {
        XCTAssertTrue(OnDemandRules.rulesEqual(nil, nil))
        XCTAssertTrue(OnDemandRules.rulesEqual(nil, []))
        XCTAssertTrue(OnDemandRules.rulesEqual([], nil))
        XCTAssertTrue(OnDemandRules.rulesEqual([], []))

        let connectAny = NEOnDemandRuleConnect()
        connectAny.interfaceTypeMatch = .any
        XCTAssertFalse(OnDemandRules.rulesEqual(nil, [connectAny]))
        XCTAssertFalse(OnDemandRules.rulesEqual([], [connectAny]))

        // Connect vs disconnect action mismatch
        let disconnectAny = NEOnDemandRuleDisconnect()
        disconnectAny.interfaceTypeMatch = .any
        XCTAssertFalse(OnDemandRules.rulesEqual([connectAny], [disconnectAny]))

        // Interface type mismatch
        let connectWiFi = NEOnDemandRuleConnect()
        connectWiFi.interfaceTypeMatch = .wiFi
        let connectCellular = NEOnDemandRuleConnect()
        connectCellular.interfaceTypeMatch = .cellular
        XCTAssertFalse(OnDemandRules.rulesEqual([connectWiFi], [connectCellular]))

        // SSID nil vs empty array treated as equal
        let wifiNilSSID = NEOnDemandRuleConnect()
        wifiNilSSID.interfaceTypeMatch = .wiFi
        wifiNilSSID.ssidMatch = nil
        let wifiEmptySSID = NEOnDemandRuleConnect()
        wifiEmptySSID.interfaceTypeMatch = .wiFi
        wifiEmptySSID.ssidMatch = []
        XCTAssertTrue(OnDemandRules.rulesEqual([wifiNilSSID], [wifiEmptySSID]))

        // SSID normalization (trimming & deduplication)
        let wifiRawSSIDs = NEOnDemandRuleDisconnect()
        wifiRawSSIDs.interfaceTypeMatch = .wiFi
        wifiRawSSIDs.ssidMatch = ["  Home  ", "Home", "Office"]
        let wifiNormalizedSSIDs = NEOnDemandRuleDisconnect()
        wifiNormalizedSSIDs.interfaceTypeMatch = .wiFi
        wifiNormalizedSSIDs.ssidMatch = ["Home", "Office"]
        XCTAssertTrue(OnDemandRules.rulesEqual([wifiRawSSIDs], [wifiNormalizedSSIDs]))

        // Different SSIDs or different order
        let wifiDifferentOrder = NEOnDemandRuleDisconnect()
        wifiDifferentOrder.interfaceTypeMatch = .wiFi
        wifiDifferentOrder.ssidMatch = ["Office", "Home"]
        XCTAssertFalse(OnDemandRules.rulesEqual([wifiNormalizedSSIDs], [wifiDifferentOrder]))

        let wifiOtherSSID = NEOnDemandRuleDisconnect()
        wifiOtherSSID.interfaceTypeMatch = .wiFi
        wifiOtherSSID.ssidMatch = ["Cafe"]
        XCTAssertFalse(OnDemandRules.rulesEqual([wifiNormalizedSSIDs], [wifiOtherSSID]))

        // Multi-rule generated arrays
        let settingsA = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Home", "Office"]
        )
        let settingsB = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["  Home  ", "Office", "Home"]
        )
        let settingsC = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: ["Home", "Office"]
        )
        XCTAssertTrue(OnDemandRules.rulesEqual(
            OnDemandRules.makeRules(for: settingsA),
            OnDemandRules.makeRules(for: settingsB)
        ))
        XCTAssertFalse(OnDemandRules.rulesEqual(
            OnDemandRules.makeRules(for: settingsA),
            OnDemandRules.makeRules(for: settingsC)
        ))
    }

    func testStartTunnelKeepsOnDemandDisabledForEmptyOnlySpecificAllowlist() async throws {
        let settings = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .onlySpecific,
            onDemandSSIDs: []
        )
        let adapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: true,
            onDemandRules: OnDemandRules.makeRules(for: SnirectSettings(
                onDemandEnabled: true,
                onDemandInterface: .wifiOnly,
                onDemandSSIDMode: .any
            )),
            connectionStatus: .disconnected
        )
        let client = NETunnelProviderManagerClient(managerLoader: { adapter })

        let state = try await client.startTunnel(settings: settings)
        XCTAssertEqual(state, .connecting)
        XCTAssertFalse(adapter.isOnDemandEnabled)
        XCTAssertEqual(adapter.onDemandRules?.count, 0)
        XCTAssertEqual(adapter.events, [
            .save(isEnabled: true, isOnDemandEnabled: false, ruleCount: 0),
            .load,
            .start(configJSON: settings.toConfigJSON()),
        ])
    }

    // MARK: - Preference Write Guards & Single-Load Deduplication

    func testStartTunnelSkipsPreferenceWritesWhenAlreadyMatching() async throws {
        // 1. On Demand disabled with nil rules already matches settings(onDemandEnabled: false)
        let disabledSettings = SnirectSettings(onDemandEnabled: false)
        let disabledAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: false,
            onDemandRules: nil,
            connectionStatus: .disconnected
        )
        let disabledClient = NETunnelProviderManagerClient(managerLoader: { disabledAdapter })

        let disabledState = try await disabledClient.startTunnel(settings: disabledSettings)
        XCTAssertEqual(disabledState, .connecting)
        XCTAssertEqual(disabledAdapter.events, [
            .start(configJSON: disabledSettings.toConfigJSON()),
        ])

        // 2. On Demand enabled with matching rules skips save/load
        let enabledSettings = SnirectSettings(
            onDemandEnabled: true,
            onDemandInterface: .wifiOnly,
            onDemandSSIDMode: .exceptSpecific,
            onDemandSSIDs: ["Home Wi-Fi"]
        )
        let enabledAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: true,
            onDemandRules: OnDemandRules.makeRules(for: enabledSettings),
            connectionStatus: .disconnected
        )
        let enabledClient = NETunnelProviderManagerClient(managerLoader: { enabledAdapter })

        let enabledState = try await enabledClient.startTunnel(settings: enabledSettings)
        XCTAssertEqual(enabledState, .connecting)
        XCTAssertEqual(enabledAdapter.events, [
            .start(configJSON: enabledSettings.toConfigJSON()),
        ])

        // 3. Changing only isEnabled still saves and reloads
        let disabledProfileAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: false,
            isOnDemandEnabled: false,
            onDemandRules: [],
            connectionStatus: .disconnected
        )
        let disabledProfileClient = NETunnelProviderManagerClient(managerLoader: { disabledProfileAdapter })
        _ = try await disabledProfileClient.startTunnel(settings: disabledSettings)
        XCTAssertEqual(disabledProfileAdapter.events, [
            .save(isEnabled: true, isOnDemandEnabled: false, ruleCount: 0),
            .load,
            .start(configJSON: disabledSettings.toConfigJSON()),
        ])
    }

    func testTunnelControllerStartLoadsManagerOnceAcrossAllPaths() async throws {
        // Disconnected + trusted CA + unchanged preferences -> 1 load, 0 saves/reloads, 1 start
        let disconnectedCounter = ReloadCounter()
        let settings = SnirectSettings(onDemandEnabled: false)
        let disconnectedAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: false,
            onDemandRules: nil,
            connectionStatus: .disconnected
        )
        let disconnectedController = TunnelController(
            client: NETunnelProviderManagerClient(managerLoader: {
                disconnectedCounter.increment()
                return disconnectedAdapter
            }),
            caTrustEvaluator: { .trusted },
            settingsLoader: { settings },
            controlReloader: {}
        )
        let startedState = try await disconnectedController.start()
        XCTAssertEqual(startedState, .connecting)
        XCTAssertEqual(disconnectedCounter.count, 1)
        XCTAssertEqual(disconnectedAdapter.events, [.start(configJSON: settings.toConfigJSON())])

        // Connected + untrusted CA -> 1 load, returns .connected immediately
        let connectedCounter = ReloadCounter()
        let connectedAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: false,
            connectionStatus: .connected
        )
        let connectedController = TunnelController(
            client: NETunnelProviderManagerClient(managerLoader: {
                connectedCounter.increment()
                return connectedAdapter
            }),
            caTrustEvaluator: { .untrusted },
            controlReloader: {}
        )
        let activeState = try await connectedController.start()
        XCTAssertEqual(activeState, .connected)
        XCTAssertEqual(connectedCounter.count, 1)
        XCTAssertTrue(connectedAdapter.events.isEmpty)

        // Disconnected + untrusted CA -> 1 load, throws .caUntrusted
        let untrustedCounter = ReloadCounter()
        let untrustedAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: false,
            connectionStatus: .disconnected
        )
        let untrustedController = TunnelController(
            client: NETunnelProviderManagerClient(managerLoader: {
                untrustedCounter.increment()
                return untrustedAdapter
            }),
            caTrustEvaluator: { .untrusted },
            controlReloader: {}
        )
        do {
            _ = try await untrustedController.start()
            XCTFail("Expected caUntrusted error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .caUntrusted)
        }
        XCTAssertEqual(untrustedCounter.count, 1)
        XCTAssertTrue(untrustedAdapter.events.isEmpty)

        // Unconfigured + untrusted CA -> 1 load, throws .caUntrusted (error precedence preserved)
        let unconfiguredUntrustedCounter = ReloadCounter()
        let unconfiguredUntrustedController = TunnelController(
            client: NETunnelProviderManagerClient(managerLoader: {
                unconfiguredUntrustedCounter.increment()
                return nil
            }),
            caTrustEvaluator: { .notGenerated },
            controlReloader: {}
        )
        do {
            _ = try await unconfiguredUntrustedController.start()
            XCTFail("Expected caNotGenerated error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .caNotGenerated)
        }
        XCTAssertEqual(unconfiguredUntrustedCounter.count, 1)

        // Unconfigured + trusted CA -> 1 load, throws .vpnNotConfigured
        let unconfiguredTrustedCounter = ReloadCounter()
        let unconfiguredTrustedController = TunnelController(
            client: NETunnelProviderManagerClient(managerLoader: {
                unconfiguredTrustedCounter.increment()
                return nil
            }),
            caTrustEvaluator: { .trusted },
            controlReloader: {}
        )
        do {
            _ = try await unconfiguredTrustedController.start()
            XCTFail("Expected vpnNotConfigured error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .vpnNotConfigured)
        }
        XCTAssertEqual(unconfiguredTrustedCounter.count, 1)
    }

    func testTunnelControllerToggleLoadsManagerOnceAcrossAllPaths() async throws {
        // Disconnected + trusted CA -> 1 load, starts on same manager
        let startCounter = ReloadCounter()
        let startReloads = ReloadCounter()
        let settings = SnirectSettings(onDemandEnabled: false)
        let startAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: false,
            onDemandRules: nil,
            connectionStatus: .disconnected
        )
        let startController = TunnelController(
            client: NETunnelProviderManagerClient(managerLoader: {
                startCounter.increment()
                return startAdapter
            }),
            caTrustEvaluator: { .trusted },
            settingsLoader: { settings },
            controlReloader: { startReloads.increment() }
        )
        let afterStart = try await startController.toggle()
        XCTAssertEqual(afterStart, .connecting)
        XCTAssertEqual(startCounter.count, 1)
        XCTAssertEqual(startReloads.count, 1)
        XCTAssertEqual(startAdapter.events, [.start(configJSON: settings.toConfigJSON())])

        // Connected + untrusted CA -> 1 load, stops on same manager without CA check
        let stopCounter = ReloadCounter()
        let stopReloads = ReloadCounter()
        let stopAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: false,
            connectionStatus: .connected
        )
        let stopController = TunnelController(
            client: NETunnelProviderManagerClient(managerLoader: {
                stopCounter.increment()
                return stopAdapter
            }),
            caTrustEvaluator: { .untrusted },
            controlReloader: { stopReloads.increment() }
        )
        let afterStop = try await stopController.toggle()
        XCTAssertEqual(afterStop, .disconnected)
        XCTAssertEqual(stopCounter.count, 1)
        XCTAssertEqual(stopReloads.count, 1)
        XCTAssertEqual(stopAdapter.events, [.stop])

        // Disconnected + untrusted CA -> 1 load, throws .caUntrusted
        let untrustedCounter = ReloadCounter()
        let untrustedAdapter = MockTunnelProviderManagerAdapter(
            isEnabled: true,
            isOnDemandEnabled: false,
            connectionStatus: .disconnected
        )
        let untrustedController = TunnelController(
            client: NETunnelProviderManagerClient(managerLoader: {
                untrustedCounter.increment()
                return untrustedAdapter
            }),
            caTrustEvaluator: { .untrusted },
            controlReloader: {}
        )
        do {
            _ = try await untrustedController.toggle()
            XCTFail("Expected caUntrusted error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .caUntrusted)
        }
        XCTAssertEqual(untrustedCounter.count, 1)
        XCTAssertTrue(untrustedAdapter.events.isEmpty)

        // Unconfigured + trusted CA -> 1 load, throws .vpnNotConfigured
        let unconfiguredCounter = ReloadCounter()
        let unconfiguredController = TunnelController(
            client: NETunnelProviderManagerClient(managerLoader: {
                unconfiguredCounter.increment()
                return nil
            }),
            caTrustEvaluator: { .trusted },
            controlReloader: {}
        )
        do {
            _ = try await unconfiguredController.toggle()
            XCTFail("Expected vpnNotConfigured error")
        } catch let error as TunnelControlError {
            XCTAssertEqual(error, .vpnNotConfigured)
        }
        XCTAssertEqual(unconfiguredCounter.count, 1)
    }
}

private final class MockTunnelProviderManagerAdapter: TunnelProviderManagerAdapting, @unchecked Sendable {
    enum Event: Equatable {
        case save(isEnabled: Bool, isOnDemandEnabled: Bool, ruleCount: Int)
        case load
        case start(configJSON: String?)
        case stop
    }

    private let lock = NSLock()
    private var _isEnabled: Bool
    private var _isOnDemandEnabled: Bool
    private var _onDemandRules: [NEOnDemandRule]?
    private var _connectionStatus: NEVPNStatus
    private var _events: [Event] = []

    let saveError: Error?
    let loadError: Error?
    let startError: Error?

    init(
        isEnabled: Bool = true,
        isOnDemandEnabled: Bool = false,
        onDemandRules: [NEOnDemandRule]? = nil,
        connectionStatus: NEVPNStatus = .disconnected,
        saveError: Error? = nil,
        loadError: Error? = nil,
        startError: Error? = nil
    ) {
        self._isEnabled = isEnabled
        self._isOnDemandEnabled = isOnDemandEnabled
        self._onDemandRules = onDemandRules
        self._connectionStatus = connectionStatus
        self.saveError = saveError
        self.loadError = loadError
        self.startError = startError
    }

    var isEnabled: Bool {
        get { lock.withLock { _isEnabled } }
        set { lock.withLock { _isEnabled = newValue } }
    }

    var isOnDemandEnabled: Bool {
        get { lock.withLock { _isOnDemandEnabled } }
        set { lock.withLock { _isOnDemandEnabled = newValue } }
    }

    var onDemandRules: [NEOnDemandRule]? {
        get { lock.withLock { _onDemandRules } }
        set { lock.withLock { _onDemandRules = newValue } }
    }

    var connectionStatus: NEVPNStatus {
        lock.withLock { _connectionStatus }
    }

    var events: [Event] {
        lock.withLock { _events }
    }

    func saveToPreferences() async throws {
        try lock.withLock {
            if let saveError {
                throw saveError
            }
            _events.append(.save(
                isEnabled: _isEnabled,
                isOnDemandEnabled: _isOnDemandEnabled,
                ruleCount: _onDemandRules?.count ?? 0
            ))
        }
    }

    func loadFromPreferences() async throws {
        try lock.withLock {
            if let loadError {
                throw loadError
            }
            _events.append(.load)
        }
    }

    func startVPNTunnel(options: [String: NSObject]?) throws {
        try lock.withLock {
            if let startError {
                throw startError
            }
            let configJSON = options?["configJSON"] as? String
            _events.append(.start(configJSON: configJSON))
            _connectionStatus = .connecting
        }
    }

    func stopVPNTunnel() {
        lock.withLock {
            _events.append(.stop)
            _connectionStatus = .disconnected
        }
    }
}
