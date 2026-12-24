import Foundation
import NetworkExtension
import SnirectCore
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
}
