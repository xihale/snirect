import SnirectCore
import SwiftUI

struct SettingsView: View {
    @EnvironmentObject private var vpn: VPNManager
    @EnvironmentObject private var languageManager: AppLanguageManager
    @Environment(\.locale) private var locale

    @State private var showPort = false
    @State private var showCASetup = false
    @State private var copiedPEM = false
    @State private var checking = false
    @State private var update: UpdateCheckResult?
    @State private var showUpdate = false

    private let github = URL(string: "https://github.com/xihale/snirect")!

    private var version: String {
        VPNManager.displayVersion
    }

    var body: some View {
        List {
            if vpn.hasPendingConfigChanges && vpn.isConnected {
                PendingBanner()
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
            }

            Section { general } header: { SectionTitle(L10n.string("settings.section.general", locale: locale)) }
            Section { network } header: { SectionTitle(L10n.string("settings.section.network", locale: locale)) }
            Section { security } header: { SectionTitle(L10n.string("settings.section.security", locale: locale)) }
            Section {
                certificate
            } header: {
                SectionTitle(L10n.string("settings.section.certificate", locale: locale))
            } footer: {
                SectionTitle(L10n.string("settings.certificate.footer", locale: locale))
            }
            Section { about } header: { SectionTitle(L10n.string("settings.section.about", locale: locale)) }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle(L10n.string("tab.settings", locale: locale))
        .sheet(isPresented: $showPort) {
            PortEditorSheet(initialPort: vpn.settings.port) { port in
                vpn.updateSettings { $0.port = port }
            }
            .presentationDetents([.medium])
        }
        .alert(updateTitle, isPresented: $showUpdate) {
            if let update, update.hasUpdate, let url = URL(string: update.releaseURL) {
                Button(L10n.string("update.action.download", locale: locale)) { UIApplication.shared.open(url) }
                Button(L10n.string("action.later", locale: locale), role: .cancel) {}
            } else {
                Button(L10n.string("action.ok", locale: locale), role: .cancel) {}
            }
        } message: {
            Text(updateMessage)
        }
        .sensoryFeedback(.selection, trigger: vpn.settings)
        .sensoryFeedback(.selection, trigger: languageManager.language)
        .sheet(isPresented: $showCASetup) {
            CASetupSheet()
        }
    }

    // MARK: Sections

    @ViewBuilder private var general: some View {
        Picker(L10n.string("settings.language", locale: locale), selection: $languageManager.language) {
            ForEach(AppLanguage.allCases) { option in
                Text(option.displayName(locale: locale)).tag(option)
            }
        }
        .tint(Theme.secondary)
    }

    @ViewBuilder private var network: some View {
        Toggle("IPv6", isOn: Binding(
            get: { vpn.settings.ipv6 },
            set: { v in vpn.updateSettings { $0.ipv6 = v } }
        ))

        Button {
            showPort = true
        } label: {
            valueRow(
                L10n.string("settings.proxyPort", locale: locale),
                vpn.settings.port == 0 ? L10n.string("common.auto", locale: locale) : String(vpn.settings.port),
                chevron: true
            )
        }

        NavigationLink {
            BypassSettingsView()
        } label: {
            valueRow(
                L10n.string("settings.bypassRules", locale: locale),
                vpn.settings.bypassSummary(locale: locale)
            )
        }

        Picker(L10n.string("settings.logLevel", locale: locale), selection: Binding(
            get: { vpn.settings.coreLogLevel },
            set: { v in vpn.updateSettings { $0.coreLogLevel = v } }
        )) {
            ForEach(CoreLogLevel.allCases) { Text($0.displayName).tag($0) }
        }
        .tint(Theme.secondary)
    }

    @ViewBuilder private var security: some View {
        NavigationLink {
            DNSSettingsView()
        } label: {
            valueRow("DNS", vpn.settings.dnsSummary(locale: locale))
        }
        NavigationLink {
            HostnameCheckView()
        } label: {
            valueRow(
                L10n.string("settings.hostnameCheck", locale: locale),
                vpn.settings.checkHostnameMode.displayName(locale: locale)
            )
        }
    }

    @ViewBuilder private var certificate: some View {
        Button { showCASetup = true } label: {
            HStack(spacing: 12) {
                Label(
                    L10n.string("settings.certificate.installTrust", locale: locale),
                    systemImage: vpn.caTrustStatus == .trusted ? "checkmark.seal.fill" : "exclamationmark.shield"
                )
                .foregroundStyle(Color.primary)
                Spacer(minLength: 12)
                Text(vpn.caTrustStatus.displayName(locale: locale))
                    .font(.subheadline)
                    .foregroundStyle(caTrustColor)
                    .lineLimit(1)
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(Theme.secondary)
            }
        }
        Button {
            Task {
                if await vpn.copyRootCAPEM() {
                    copiedPEM = true
                    try? await Task.sleep(for: .seconds(1.5))
                    copiedPEM = false
                }
            }
        } label: {
            HStack {
                Label(L10n.string("settings.certificate.copyPEM", locale: locale), systemImage: "doc.on.doc")
                Spacer()
                if copiedPEM { Image(systemName: "checkmark").foregroundStyle(Theme.success) }
            }
        }
        Button { vpn.openSystemSettings() } label: {
            Label(L10n.string("settings.certificate.openAppSettings", locale: locale), systemImage: "gear")
        }
    }

    private var caTrustColor: Color {
        switch vpn.caTrustStatus {
        case .trusted: return Theme.success
        case .untrusted, .notGenerated: return Theme.warning
        case .unknown: return Theme.secondary
        }
    }

    @ViewBuilder private var about: some View {
        Button {
            guard !checking else { return }
            checking = true
            Task {
                update = await vpn.checkForUpdates()
                checking = false
                showUpdate = true
            }
        } label: {
            HStack {
                Label(L10n.string("settings.about.checkUpdates", locale: locale), systemImage: "arrow.down.circle")
                Spacer()
                if checking { ProgressView() }
            }
        }
        LabeledContent(L10n.string("settings.about.version", locale: locale)) {
            Text(version).foregroundStyle(Theme.secondary).monospacedDigit()
        }
        Link(destination: github) {
            HStack {
                Label("GitHub", systemImage: "chevron.left.forwardslash.chevron.right")
                Spacer()
                Image(systemName: "arrow.up.right").font(.footnote).foregroundStyle(Theme.secondary)
            }
        }
    }

    private func valueRow(_ title: String, _ value: String, chevron: Bool = false) -> some View {
        HStack {
            Text(title).foregroundStyle(Color.primary)
            Spacer(minLength: 12)
            Text(value).foregroundStyle(Theme.secondary).lineLimit(1)
            if chevron {
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(Theme.secondary)
            }
        }
    }

    private var isNoStableRelease: Bool {
        guard let update else { return false }
        return update.error.localizedCaseInsensitiveContains("no stable release")
    }

    private var updateTitle: String {
        guard let update else { return L10n.string("settings.about.checkUpdates", locale: locale) }
        if isNoStableRelease { return L10n.string("update.title.noStable", locale: locale) }
        if !update.error.isEmpty { return L10n.string("update.title.failed", locale: locale) }
        return L10n.string(update.hasUpdate ? "update.title.available" : "update.title.upToDate", locale: locale)
    }

    private var updateMessage: String {
        guard let update else { return "" }
        if isNoStableRelease { return L10n.format("update.message.betaNoStable", locale: locale, version) }
        if !update.error.isEmpty { return update.error }
        return update.hasUpdate
            ? L10n.format("update.message.latest", locale: locale, update.latestVersion)
            : L10n.format("update.message.current", locale: locale, version)
    }
}

// MARK: - TLS hostname check

struct HostnameCheckView: View {
    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.locale) private var locale
    @State private var confirmOff = false

    var body: some View {
        List {
            Section {
                ForEach(CheckHostnameMode.allCases) { mode in
                    Button {
                        if mode == .off { confirmOff = true } else { vpn.updateSettings { $0.checkHostnameMode = mode } }
                    } label: {
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(mode.displayName(locale: locale)).foregroundStyle(Color.primary)
                                Text(mode.subtitle(locale: locale)).font(.footnote).foregroundStyle(Theme.secondary)
                            }
                            Spacer()
                            if vpn.settings.checkHostnameMode == mode {
                                Image(systemName: "checkmark").fontWeight(.semibold).foregroundStyle(Color.primary)
                            }
                        }
                    }
                    .accessibilityAddTraits(vpn.settings.checkHostnameMode == mode ? .isSelected : [])
                }
            }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle(L10n.string("settings.hostnameCheck", locale: locale))
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog(
            L10n.string("hostnameCheck.confirmOff.title", locale: locale),
            isPresented: $confirmOff,
            titleVisibility: .visible
        ) {
            Button(L10n.string("hostnameCheck.confirmOff.action", locale: locale), role: .destructive) {
                vpn.updateSettings { $0.checkHostnameMode = .off }
            }
            Button(L10n.string("action.cancel", locale: locale), role: .cancel) {}
        }
    }
}

// MARK: - DNS

struct DNSSettingsView: View {
    private struct EditorRequest: Identifiable {
        let id = UUID()
        let index: Int?
        let initialValue: String
    }

    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.locale) private var locale

    @State private var bootstrap = ""
    @State private var bootstrapError: String?
    @State private var editorRequest: EditorRequest?
    @State private var showLastUpstreamDialog = false

    var body: some View {
        List {
            Section { presets } header: { SectionTitle(L10n.string("dns.section.presets", locale: locale)) }
            Section {
                ForEach(Array(vpn.settings.nameservers.enumerated()), id: \.offset) { index, server in
                    Button {
                        editorRequest = EditorRequest(index: index, initialValue: server)
                    } label: {
                        HStack(spacing: 10) {
                            Text(kind(server))
                                .font(.caption2.weight(.bold).monospaced())
                                .foregroundStyle(Theme.secondary)
                                .frame(width: 30, alignment: .leading)
                            Text(server)
                                .font(.footnote.monospaced())
                                .foregroundStyle(Color.primary)
                                .lineLimit(1).truncationMode(.middle)
                        }
                    }
                }
                .onDelete(perform: handleDeleteUpstreams)
                Button {
                    editorRequest = EditorRequest(index: nil, initialValue: "")
                } label: { Label(L10n.string("dns.action.addUpstream", locale: locale), systemImage: "plus") }
            } header: {
                SectionTitle(L10n.string("dns.section.upstreams", locale: locale))
            } footer: {
                if vpn.settings.nameservers.count <= 1 {
                    Text(L10n.string("dns.upstreams.minimumFooter", locale: locale))
                        .foregroundStyle(Theme.secondary)
                }
            }
            Section {
                TextField("tls://223.5.5.5", text: $bootstrap)
                    .font(.footnote.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.done)
                    .onChange(of: bootstrap) { _, newValue in
                        let validation = SettingsValidator.validateBootstrapDNSList(newValue, locale: locale)
                        bootstrapError = validation.errorMessage
                    }
                    .onChange(of: locale) { _, newLocale in
                        if bootstrapError != nil {
                            bootstrapError = SettingsValidator.validateBootstrapDNSList(bootstrap, locale: newLocale).errorMessage
                        }
                    }
                    .onSubmit(saveBootstrap)
            } header: {
                SectionTitle(L10n.string("dns.section.bootstrap", locale: locale))
            } footer: {
                if let bootstrapError {
                    Text(bootstrapError)
                        .foregroundStyle(Theme.danger)
                } else {
                    Text(L10n.format(
                        "dns.bootstrap.defaultFooter",
                        locale: locale,
                        SnirectSettings.defaultBootstrapDNS.joined(separator: ", ")
                    ))
                        .foregroundStyle(Theme.secondary)
                }
            }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle("DNS")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { EditButton() }
        .onAppear {
            bootstrap = vpn.settings.bootstrapDNS.joined(separator: ", ")
            bootstrapError = nil
        }
        .onDisappear(perform: saveBootstrap)
        .sheet(item: $editorRequest) { request in
            DNSUpstreamEditorSheet(
                title: L10n.string(
                    request.index == nil ? "dns.action.addUpstream" : "dns.action.editUpstream",
                    locale: locale
                ),
                initialValue: request.initialValue
            ) { value in
                vpn.updateSettings { s in
                    if let i = request.index, i < s.nameservers.count {
                        s.nameservers[i] = value
                    } else {
                        s.nameservers.append(value)
                    }
                }
            }
            .presentationDetents([.medium])
        }
        .confirmationDialog(
            L10n.string("dns.lastUpstream.title", locale: locale),
            isPresented: $showLastUpstreamDialog,
            titleVisibility: .visible
        ) {
            Button(L10n.string("dns.lastUpstream.restoreDefault", locale: locale)) {
                vpn.updateSettings { $0.nameservers = SnirectSettings.defaultNameservers }
            }
            Button(L10n.string("dns.lastUpstream.keepCurrent", locale: locale), role: .cancel) {}
        } message: {
            Text(L10n.string("dns.lastUpstream.message", locale: locale))
        }
    }

    @ViewBuilder private var presets: some View {
        ForEach(DNSPreset.all) { preset in
            Button {
                vpn.updateSettings { $0.nameservers = preset.nameservers; $0.bootstrapDNS = preset.bootstrapDNS }
                bootstrap = preset.bootstrapDNS.joined(separator: ", ")
                bootstrapError = nil
            } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(preset.name(locale: locale)).foregroundStyle(Color.primary)
                        Text(preset.subtitle(locale: locale)).font(.footnote).foregroundStyle(Theme.secondary)
                    }
                    Spacer()
                    if vpn.settings.nameservers == preset.nameservers {
                        Image(systemName: "checkmark").fontWeight(.semibold).foregroundStyle(Color.primary)
                    }
                }
            }
        }
    }

    private func handleDeleteUpstreams(at offsets: IndexSet) {
        let remainingCount = vpn.settings.nameservers.count - offsets.count
        guard remainingCount > 0 else {
            showLastUpstreamDialog = true
            return
        }
        vpn.updateSettings { s in
            for i in offsets.sorted(by: >) where i < s.nameservers.count {
                s.nameservers.remove(at: i)
            }
        }
    }

    private func saveBootstrap() {
        let validation = SettingsValidator.validateBootstrapDNSList(bootstrap, locale: locale)
        bootstrapError = validation.errorMessage
        guard validation.isValid else { return }
        vpn.updateSettings {
            $0.bootstrapDNS = validation.entries.isEmpty ? SnirectSettings.defaultBootstrapDNS : validation.entries
        }
    }

    private func kind(_ s: String) -> String {
        let lower = s.lowercased()
        if lower.hasPrefix("https://") { return "DoH" }
        if lower.hasPrefix("tls://") { return "DoT" }
        if lower.hasPrefix("quic://") { return "DoQ" }
        if lower.hasPrefix("tcp://") { return "TCP" }
        return "UDP"
    }
}

private struct PortEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.locale) private var locale
    @FocusState private var isFocused: Bool
    @State private var draft: String

    let onSave: (Int) -> Void

    init(initialPort: Int, onSave: @escaping (Int) -> Void) {
        _draft = State(initialValue: initialPort == 0 ? "" : String(initialPort))
        self.onSave = onSave
    }

    private var validation: PortValidationResult {
        SettingsValidator.validatePort(draft, locale: locale)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField(L10n.string("portEditor.placeholder", locale: locale), text: $draft)
                        .keyboardType(.numberPad)
                        .monospacedDigit()
                        .focused($isFocused)
                        .submitLabel(.done)
                        .onSubmit(commit)
                } header: {
                    SectionTitle(L10n.string("portEditor.sectionHeader", locale: locale))
                } footer: {
                    if let error = validation.errorMessage {
                        Text(error)
                            .foregroundStyle(Theme.danger)
                    } else {
                        Text(L10n.string("portEditor.footer", locale: locale))
                            .foregroundStyle(Theme.secondary)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(Theme.background)
            .navigationTitle(L10n.string("settings.proxyPort", locale: locale))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n.string("action.cancel", locale: locale)) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L10n.string("action.save", locale: locale), action: commit)
                        .disabled(!validation.isValid)
                }
            }
            .onAppear { isFocused = true }
        }
    }

    private func commit() {
        guard let port = validation.port else { return }
        onSave(port)
        dismiss()
    }
}

private struct DNSUpstreamEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.locale) private var locale
    @FocusState private var isFocused: Bool
    @State private var draft: String

    let title: String
    let onSave: (String) -> Void

    init(title: String, initialValue: String, onSave: @escaping (String) -> Void) {
        self.title = title
        _draft = State(initialValue: initialValue)
        self.onSave = onSave
    }

    private var validation: DNSValidationResult {
        SettingsValidator.validateDNSUpstream(draft, locale: locale)
    }

    private var showInlineError: Bool {
        !draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !validation.isValid
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("https://dns.alidns.com/dns-query", text: $draft)
                        .font(.footnote.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .focused($isFocused)
                        .submitLabel(.done)
                        .onSubmit(commit)
                } header: {
                    SectionTitle(L10n.string("dnsEditor.sectionHeader", locale: locale))
                } footer: {
                    if showInlineError, let error = validation.errorMessage {
                        Text(error)
                            .foregroundStyle(Theme.danger)
                    } else {
                        Text(SettingsValidator.dnsFormatHint(locale: locale))
                            .foregroundStyle(Theme.secondary)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(Theme.background)
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n.string("action.cancel", locale: locale)) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L10n.string("action.save", locale: locale), action: commit)
                        .disabled(!validation.isValid)
                }
            }
            .onAppear { isFocused = true }
        }
    }

    private func commit() {
        guard let normalized = validation.normalized else { return }
        onSave(normalized)
        dismiss()
    }
}

// MARK: - Bypass Rules

struct BypassSettingsView: View {
    private struct EditorRequest: Identifiable {
        let id = UUID()
        let index: Int?
        let initialValue: String
    }

    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.locale) private var locale
    @State private var editorRequest: EditorRequest?

    var body: some View {
        List {
            if vpn.hasPendingConfigChanges && vpn.isConnected {
                PendingBanner()
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
            }

            Section {
                Toggle(L10n.string("bypass.lan.toggle", locale: locale), isOn: Binding(
                    get: { vpn.settings.bypassLAN },
                    set: { v in vpn.updateSettings { $0.bypassLAN = v } }
                ))
            } header: {
                SectionTitle(L10n.string("bypass.section.localAndLAN", locale: locale))
            } footer: {
                Text(L10n.string("bypass.lan.footer", locale: locale))
                    .foregroundStyle(Theme.secondary)
            }

            Section {
                if vpn.settings.bypassDomains.isEmpty {
                    Text(L10n.string("bypass.custom.empty", locale: locale))
                        .font(.subheadline)
                        .foregroundStyle(Theme.secondary)
                } else {
                    ForEach(Array(vpn.settings.bypassDomains.enumerated()), id: \.offset) { index, entry in
                        Button {
                            editorRequest = EditorRequest(index: index, initialValue: entry)
                        } label: {
                            HStack(spacing: 10) {
                                Text(ruleKind(entry))
                                    .font(.caption2.weight(.bold).monospaced())
                                    .foregroundStyle(Theme.secondary)
                                    .frame(width: 38, alignment: .leading)
                                Text(entry)
                                    .font(.footnote.monospaced())
                                    .foregroundStyle(Color.primary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                        }
                    }
                    .onDelete(perform: handleDeleteBypassDomains)
                }
                Button {
                    editorRequest = EditorRequest(index: nil, initialValue: "")
                } label: {
                    Label(L10n.string("bypass.action.addRule", locale: locale), systemImage: "plus")
                }
            } header: {
                SectionTitle(L10n.string("bypass.section.custom", locale: locale))
            } footer: {
                Text(L10n.string("bypass.custom.footer", locale: locale))
                    .foregroundStyle(Theme.secondary)
            }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle(L10n.string("settings.bypassRules", locale: locale))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if !vpn.settings.bypassDomains.isEmpty {
                EditButton()
            }
        }
        .sheet(item: $editorRequest) { request in
            BypassDomainEditorSheet(
                title: L10n.string(
                    request.index == nil ? "bypass.action.addBypassRule" : "bypass.action.editBypassRule",
                    locale: locale
                ),
                initialValue: request.initialValue,
                existingDomains: existingDomains(excluding: request.index)
            ) { value in
                vpn.updateSettings { s in
                    if let i = request.index, i < s.bypassDomains.count {
                        s.bypassDomains[i] = value
                    } else {
                        s.bypassDomains.append(value)
                    }
                }
            }
            .presentationDetents([.medium])
        }
    }

    private func existingDomains(excluding index: Int?) -> Set<String> {
        var result: Set<String> = []
        for (i, entry) in vpn.settings.bypassDomains.enumerated() where i != index {
            result.insert(entry.lowercased())
        }
        return result
    }

    private func handleDeleteBypassDomains(at offsets: IndexSet) {
        vpn.updateSettings { s in
            for i in offsets.sorted(by: >) where i < s.bypassDomains.count {
                s.bypassDomains.remove(at: i)
            }
        }
    }

    private func ruleKind(_ entry: String) -> String {
        if entry.contains("/") { return "CIDR" }
        if entry.hasPrefix("*.") { return L10n.string("bypass.kind.wildcard", locale: locale) }
        if entry.contains(":") || entry.allSatisfy({ $0.isASCII && ($0.isNumber || $0 == ".") }) {
            return "IP"
        }
        return L10n.string("bypass.kind.domain", locale: locale)
    }
}

private struct BypassDomainEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.locale) private var locale
    @FocusState private var isFocused: Bool
    @State private var draft: String

    let title: String
    let existingDomains: Set<String>
    let onSave: (String) -> Void

    init(
        title: String,
        initialValue: String,
        existingDomains: Set<String>,
        onSave: @escaping (String) -> Void
    ) {
        self.title = title
        self.existingDomains = existingDomains
        _draft = State(initialValue: initialValue)
        self.onSave = onSave
    }

    private var validation: BypassDomainValidationResult {
        SettingsValidator.validateBypassDomain(draft, locale: locale)
    }

    private var isDuplicate: Bool {
        guard let normalized = validation.normalized else { return false }
        return existingDomains.contains(normalized)
    }

    private var canSave: Bool {
        validation.isValid && !isDuplicate
    }

    private var inlineErrorMessage: String? {
        if isDuplicate {
            return L10n.string("bypass.error.duplicate", locale: locale)
        }
        if !draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !validation.isValid {
            return validation.errorMessage
        }
        return nil
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("*.example.com", text: $draft)
                        .font(.footnote.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .focused($isFocused)
                        .submitLabel(.done)
                        .onSubmit(commit)
                } header: {
                    SectionTitle(L10n.string("bypassEditor.sectionHeader", locale: locale))
                } footer: {
                    if let error = inlineErrorMessage {
                        Text(error)
                            .foregroundStyle(Theme.danger)
                    } else {
                        Text(SettingsValidator.bypassFormatHint(locale: locale))
                            .foregroundStyle(Theme.secondary)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(Theme.background)
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n.string("action.cancel", locale: locale)) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L10n.string("action.save", locale: locale), action: commit)
                        .disabled(!canSave)
                }
            }
            .onAppear { isFocused = true }
        }
    }

    private func commit() {
        guard canSave, let normalized = validation.normalized else { return }
        onSave(normalized)
        dismiss()
    }
}
