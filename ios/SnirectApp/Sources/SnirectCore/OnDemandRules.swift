import Foundation
import NetworkExtension

public enum OnDemandRules {
    /// Maps saved Connect On Demand settings to ordered `NEOnDemandRule` instances.
    public static func makeRules(for settings: SnirectSettings) -> [NEOnDemandRule] {
        guard settings.onDemandEnabled else { return [] }

        let ssids = SettingsValidator.normalizeSSIDs(settings.onDemandSSIDs)

        func connectRule(
            interface: NEOnDemandRuleInterfaceType,
            ssids: [String]? = nil
        ) -> NEOnDemandRuleConnect {
            let rule = NEOnDemandRuleConnect()
            rule.interfaceTypeMatch = interface
            rule.ssidMatch = ssids
            return rule
        }

        func disconnectRule(
            interface: NEOnDemandRuleInterfaceType,
            ssids: [String]? = nil
        ) -> NEOnDemandRuleDisconnect {
            let rule = NEOnDemandRuleDisconnect()
            rule.interfaceTypeMatch = interface
            rule.ssidMatch = ssids
            return rule
        }

        switch settings.onDemandInterface {
        case .cellularOnly:
            return [
                connectRule(interface: .cellular),
                disconnectRule(interface: .wiFi),
            ]

        case .wifiOnly:
            var rules: [NEOnDemandRule] = []
            switch settings.onDemandSSIDMode {
            case .any:
                rules.append(connectRule(interface: .wiFi))
            case .onlySpecific:
                if !ssids.isEmpty {
                    rules.append(connectRule(interface: .wiFi, ssids: ssids))
                }
                rules.append(disconnectRule(interface: .wiFi))
            case .exceptSpecific:
                if !ssids.isEmpty {
                    rules.append(disconnectRule(interface: .wiFi, ssids: ssids))
                }
                rules.append(connectRule(interface: .wiFi))
            }
            rules.append(disconnectRule(interface: .cellular))
            return rules

        case .any:
            switch settings.onDemandSSIDMode {
            case .any:
                return [connectRule(interface: .any)]
            case .onlySpecific:
                var rules: [NEOnDemandRule] = []
                if !ssids.isEmpty {
                    rules.append(connectRule(interface: .wiFi, ssids: ssids))
                }
                rules.append(disconnectRule(interface: .wiFi))
                rules.append(connectRule(interface: .any))
                return rules
            case .exceptSpecific:
                var rules: [NEOnDemandRule] = []
                if !ssids.isEmpty {
                    rules.append(disconnectRule(interface: .wiFi, ssids: ssids))
                }
                rules.append(connectRule(interface: .any))
                return rules
            }
        }
    }
}
