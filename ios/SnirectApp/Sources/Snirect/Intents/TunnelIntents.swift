import AppIntents
import Foundation
import SnirectCore

enum TunnelStatusAppEnum: String, AppEnum {
    case connected
    case connecting
    case disconnecting
    case disconnected

    static var typeDisplayRepresentation: TypeDisplayRepresentation {
        TypeDisplayRepresentation(name: "Tunnel Status")
    }

    static var caseDisplayRepresentations: [TunnelStatusAppEnum: DisplayRepresentation] {
        [
            .connected: DisplayRepresentation(title: "Connected"),
            .connecting: DisplayRepresentation(title: "Connecting"),
            .disconnecting: DisplayRepresentation(title: "Disconnecting"),
            .disconnected: DisplayRepresentation(title: "Disconnected"),
        ]
    }

    init(state: TunnelConnectionState) {
        switch state {
        case .connected:
            self = .connected
        case .connecting, .reasserting:
            self = .connecting
        case .disconnecting:
            self = .disconnecting
        case .disconnected:
            self = .disconnected
        }
    }
}

struct StartTunnelIntent: AppIntent {
    static var title: LocalizedStringResource = "Start Snirect"
    static var description = IntentDescription("Start the Snirect proxy tunnel.")
    static var openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult & ReturnsValue<TunnelStatusAppEnum> & ProvidesDialog {
        let state = try await TunnelController.shared.start()
        let result = TunnelStatusAppEnum(state: state)
        let dialogText = state == .connected
            ? L10n.string("intent.dialog.alreadyConnected")
            : L10n.string("intent.dialog.started")
        return .result(value: result, dialog: IntentDialog(stringLiteral: dialogText))
    }
}

struct StopTunnelIntent: AppIntent {
    static var title: LocalizedStringResource = "Stop Snirect"
    static var description = IntentDescription("Stop the Snirect proxy tunnel.")
    static var openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult & ReturnsValue<TunnelStatusAppEnum> & ProvidesDialog {
        let state = try await TunnelController.shared.stop()
        let result = TunnelStatusAppEnum(state: state)
        let dialogText = L10n.string("intent.dialog.stopped")
        return .result(value: result, dialog: IntentDialog(stringLiteral: dialogText))
    }
}

struct ToggleTunnelIntent: AppIntent {
    static var title: LocalizedStringResource = "Toggle Snirect"
    static var description = IntentDescription("Toggle the Snirect proxy tunnel on or off.")
    static var openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult & ReturnsValue<TunnelStatusAppEnum> & ProvidesDialog {
        let state = try await TunnelController.shared.toggle()
        let result = TunnelStatusAppEnum(state: state)
        let dialogText = state.isActive
            ? L10n.string("intent.dialog.started")
            : L10n.string("intent.dialog.stopped")
        return .result(value: result, dialog: IntentDialog(stringLiteral: dialogText))
    }
}

struct GetTunnelStatusIntent: AppIntent {
    static var title: LocalizedStringResource = "Get Snirect Status"
    static var description = IntentDescription("Check whether the Snirect proxy tunnel is currently active.")
    static var openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult & ReturnsValue<TunnelStatusAppEnum> & ProvidesDialog {
        let state = await TunnelController.shared.currentState()
        let result = TunnelStatusAppEnum(state: state)
        let dialogText = L10n.format("intent.dialog.status", state.displayName)
        return .result(value: result, dialog: IntentDialog(stringLiteral: dialogText))
    }
}

struct SnirectShortcuts: AppShortcutsProvider {
    static var shortcutTileColor: ShortcutTileColor = .blue

    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: StartTunnelIntent(),
            phrases: [
                "Start \(.applicationName)",
                "Connect \(.applicationName)",
                "Turn on \(.applicationName)",
            ],
            shortTitle: "Start Snirect",
            systemImageName: "checkmark.shield.fill"
        )
        AppShortcut(
            intent: StopTunnelIntent(),
            phrases: [
                "Stop \(.applicationName)",
                "Disconnect \(.applicationName)",
                "Turn off \(.applicationName)",
            ],
            shortTitle: "Stop Snirect",
            systemImageName: "shield.slash"
        )
        AppShortcut(
            intent: ToggleTunnelIntent(),
            phrases: [
                "Toggle \(.applicationName)",
                "Switch \(.applicationName)",
            ],
            shortTitle: "Toggle Snirect",
            systemImageName: "shield.lefthalf.filled"
        )
        AppShortcut(
            intent: GetTunnelStatusIntent(),
            phrases: [
                "Get \(.applicationName) status",
                "Check \(.applicationName) status",
            ],
            shortTitle: "Snirect Status",
            systemImageName: "shield"
        )
    }
}
