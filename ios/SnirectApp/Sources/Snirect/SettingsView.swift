import SnirectCore
import SwiftUI
import UniformTypeIdentifiers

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

    @State private var showExporter = false
    @State private var exportDocument = SettingsBackupDocument()
    @State private var showImporter = false
    @State private var pendingImport: SettingsBackupImportPreview?
    @State private var showImportConfirm = false
    @State private var showResetConfirm = false
    @State private var backupNoticeTitle = ""
    @State private var backupNoticeMessage = ""
    @State private var backupNoticeOffersReconnect = false
    @State private var showBackupNotice = false

    private let github = URL(string: "https://github.com/xihale/snirect")!

    private var version: String {
        VPNManager.displayVersion
    }

    var body: some View {
        List {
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
            Section {
                backupAndReset
            } header: {
                SectionTitle(L10n.string("settings.section.backupAndReset", locale: locale))
            } footer: {
                SectionTitle(L10n.string("settings.backup.footer", locale: locale))
            }
            Section { about } header: { SectionTitle(L10n.string("settings.section.about", locale: locale)) }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .safeAreaInset(edge: .bottom) {
            if vpn.hasPendingConfigChanges && vpn.isConnected {
                PendingBanner()
                    .padding(.horizontal, 16)
                    .padding(.top, 8)
                    .padding(.bottom, 12)
                    .shadow(color: .black.opacity(0.08), radius: 8, y: 2)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.easeInOut(duration: 0.2), value: vpn.hasPendingConfigChanges && vpn.isConnected)
        .navigationTitle(L10n.string("tab.settings", locale: locale))
        .sheet(isPresented: $showPort) {
            ValidatedTextEditorSheet<Int>(
                title: L10n.string("settings.proxyPort", locale: locale),
                sectionHeader: L10n.string("portEditor.sectionHeader", locale: locale),
                placeholder: L10n.string("portEditor.placeholder", locale: locale),
                initialText: vpn.settings.port == 0 ? "" : String(vpn.settings.port),
                footerHint: L10n.string("portEditor.footer", locale: locale),
                inputStyle: .numeric,
                suppressEmptyError: false,
                validate: { raw, locale in
                    let result = SettingsValidator.validatePort(raw, locale: locale)
                    if result.isValid, let port = result.port {
                        return .valid(port)
                    }
                    return .invalid(result.errorMessage)
                },
                onSave: { port in
                    vpn.updateSettings { $0.port = port }
                }
            )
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
        .fileExporter(
            isPresented: $showExporter,
            document: exportDocument,
            contentType: .json,
            defaultFilename: SettingsBackupLimits.defaultFilename
        ) { result in
            switch result {
            case .success:
                presentBackupNotice(
                    title: L10n.string("settings.backup.export.success.title", locale: locale),
                    message: L10n.string("settings.backup.export.success.message", locale: locale)
                )
            case let .failure(error):
                presentBackupNotice(
                    title: L10n.string("settings.backup.export.failed.title", locale: locale),
                    message: backupErrorMessage(error)
                )
            }
        }
        .fileImporter(
            isPresented: $showImporter,
            allowedContentTypes: [.json]
        ) { result in
            handleImportSelection(result)
        }
        .alert(
            L10n.string("settings.backup.import.confirm.title", locale: locale),
            isPresented: $showImportConfirm,
            presenting: pendingImport
        ) { preview in
            Button(
                L10n.string("settings.backup.import.confirm.action", locale: locale),
                role: preview.clearedFields.isEmpty ? nil : .destructive
            ) {
                vpn.applyImportedSettings(preview.settings)
                pendingImport = nil
                let needsReconnect = vpn.hasPendingConfigChanges && vpn.isConnected
                presentBackupNotice(
                    title: L10n.string("settings.backup.import.success.title", locale: locale),
                    message: importSuccessMessage(preview, needsReconnect: needsReconnect),
                    offersReconnect: needsReconnect
                )
            }
            Button(L10n.string("action.cancel", locale: locale), role: .cancel) {
                pendingImport = nil
            }
        } message: { preview in
            Text(importPreviewMessage(preview))
        }
        .confirmationDialog(
            L10n.string("settings.reset.confirm.title", locale: locale),
            isPresented: $showResetConfirm,
            titleVisibility: .visible
        ) {
            Button(L10n.string("settings.reset.confirm.action", locale: locale), role: .destructive) {
                vpn.resetSettingsToDefaults()
                let needsReconnect = vpn.hasPendingConfigChanges && vpn.isConnected
                presentBackupNotice(
                    title: L10n.string("settings.reset.success.title", locale: locale),
                    message: L10n.string(
                        needsReconnect
                            ? "settings.reset.success.messageReconnect"
                            : "settings.reset.success.message",
                        locale: locale
                    ),
                    offersReconnect: needsReconnect
                )
            }
            Button(L10n.string("action.cancel", locale: locale), role: .cancel) {}
        } message: {
            Text(resetConfirmationMessage)
        }
        .alert(backupNoticeTitle, isPresented: $showBackupNotice) {
            if backupNoticeOffersReconnect && vpn.hasPendingConfigChanges && vpn.isConnected {
                Button(L10n.string("action.reconnect", locale: locale)) {
                    vpn.reconnect()
                }
                Button(L10n.string("action.later", locale: locale), role: .cancel) {}
            } else {
                Button(L10n.string("action.ok", locale: locale), role: .cancel) {}
            }
        } message: {
            Text(backupNoticeMessage)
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
            RulesSettingsView()
        } label: {
            valueRow(
                L10n.string("settings.rules", locale: locale),
                vpn.rulesSummary(locale: locale)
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

        NavigationLink {
            OnDemandSettingsView()
        } label: {
            valueRow(
                L10n.string("settings.onDemand", locale: locale),
                vpn.settings.onDemandSummary(locale: locale)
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
        NavigationLink {
            DiagnosticsView()
        } label: {
            valueRow(
                L10n.string("settings.diagnostics.title", locale: locale),
                L10n.string("settings.diagnostics.subtitle", locale: locale)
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
                    .foregroundStyle(vpn.caTrustStatus.statusColor)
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
        NavigationLink {
            CertificateHelpView()
        } label: {
            Label(L10n.string("settings.certificate.help", locale: locale), systemImage: "questionmark.circle")
                .foregroundStyle(Color.primary)
        }
    }

    @ViewBuilder private var backupAndReset: some View {
        Button {
            do {
                let data = try vpn.exportSettingsBackupData()
                exportDocument = SettingsBackupDocument(data: data)
                showExporter = true
            } catch {
                presentBackupNotice(
                    title: L10n.string("settings.backup.export.failed.title", locale: locale),
                    message: backupErrorMessage(error)
                )
            }
        } label: {
            Label(L10n.string("settings.backup.export", locale: locale), systemImage: "square.and.arrow.up")
        }

        Button {
            showImporter = true
        } label: {
            Label(L10n.string("settings.backup.import", locale: locale), systemImage: "square.and.arrow.down")
        }

        Button(role: .destructive) {
            showResetConfirm = true
        } label: {
            Label(L10n.string("settings.backup.resetDefaults", locale: locale), systemImage: "arrow.counterclockwise")
        }
    }

    private func handleImportSelection(_ result: Result<URL, Error>) {
        do {
            let url = try result.get()
            let accessed = url.startAccessingSecurityScopedResource()
            defer {
                if accessed {
                    url.stopAccessingSecurityScopedResource()
                }
            }

            if let fileSize = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize,
               fileSize > SettingsBackupLimits.maxBackupBytes
            {
                throw SettingsBackupError.fileTooLarge(
                    actualBytes: fileSize,
                    maxBytes: SettingsBackupLimits.maxBackupBytes
                )
            }

            let data = try Data(contentsOf: url)
            let preview = try vpn.previewSettingsBackup(from: data, locale: locale)
            pendingImport = preview
            showImportConfirm = true
        } catch {
            presentBackupNotice(
                title: L10n.string("settings.backup.import.failed.title", locale: locale),
                message: backupErrorMessage(error)
            )
        }
    }

    private var resetConfirmationMessage: String {
        Self.resetConfirmationMessage(for: vpn.settings, locale: locale)
    }

    private func importPreviewMessage(_ preview: SettingsBackupImportPreview) -> String {
        Self.importPreviewMessage(preview, locale: locale)
    }

    private func formatRestoredFields(_ fields: [String]) -> String {
        Self.formatFieldList(fields, locale: locale)
    }

    static func resetConfirmationMessage(for settings: SnirectSettings, locale: Locale) -> String {
        var items: [String] = []
        let customRulesCount = settings.customRulesCount
        if customRulesCount > 0 {
            let key = customRulesCount == 1
                ? "settings.reset.confirm.item.customRules.one"
                : "settings.reset.confirm.item.customRules.other"
            items.append(L10n.format(key, locale: locale, Int64(customRulesCount)))
        }
        let bypassCount = settings.bypassDomains.count
        if bypassCount > 0 {
            let key = bypassCount == 1
                ? "settings.reset.confirm.item.bypassRules.one"
                : "settings.reset.confirm.item.bypassRules.other"
            items.append(L10n.format(key, locale: locale, Int64(bypassCount)))
        }
        let updateURLsCount = settings.ruleUpdateURLs.count
        if updateURLsCount > 0 {
            let key = updateURLsCount == 1
                ? "settings.reset.confirm.item.ruleUpdateURLs.one"
                : "settings.reset.confirm.item.ruleUpdateURLs.other"
            items.append(L10n.format(key, locale: locale, Int64(updateURLsCount)))
        }
        let onDemandSSIDsCount = settings.onDemandSSIDs.count
        if onDemandSSIDsCount > 0 {
            let key = onDemandSSIDsCount == 1
                ? "settings.reset.confirm.item.onDemandSSIDs.one"
                : "settings.reset.confirm.item.onDemandSSIDs.other"
            items.append(L10n.format(key, locale: locale, Int64(onDemandSSIDsCount)))
        }
        guard !items.isEmpty else {
            return L10n.string("settings.reset.confirm.message", locale: locale)
        }
        return L10n.format(
            "settings.reset.confirm.messageWithItems",
            locale: locale,
            formatFieldList(items, locale: locale)
        )
    }

    static func importPreviewMessage(_ preview: SettingsBackupImportPreview, locale: Locale) -> String {
        var sections: [String] = []
        if let platform = preview.sourcePlatform {
            sections.append(
                L10n.format("settings.backup.import.preview.platform", locale: locale, platform.uppercased())
            )
        }
        let fieldsSummary = [
            L10n.string("settings.backup.import.preview.fieldsHeader", locale: locale),
            formatFieldList(preview.restoredFields, locale: locale),
        ].joined(separator: "\n")
        sections.append(fieldsSummary)
        if !preview.clearedFields.isEmpty {
            sections.append(
                L10n.format(
                    "settings.backup.import.preview.clearedWarning",
                    locale: locale,
                    formatFieldList(preview.clearedFields, locale: locale)
                )
            )
        }
        return sections.joined(separator: "\n\n")
    }

    static func formatFieldList(_ fields: [String], locale: Locale) -> String {
        let formatter = ListFormatter()
        formatter.locale = locale
        if let formatted = formatter.string(from: fields), !formatted.isEmpty {
            return formatted
        }
        return fields.joined(separator: L10n.string("settings.backup.listSeparator", locale: locale))
    }

    private func backupErrorMessage(_ error: Error) -> String {
        if let backupError = error as? SettingsBackupError {
            return backupError.localizedDescription(locale: locale)
        }
        return error.localizedDescription
    }

    private func importSuccessMessage(_ preview: SettingsBackupImportPreview, needsReconnect: Bool) -> String {
        let key = needsReconnect
            ? "settings.backup.import.success.messageReconnect"
            : "settings.backup.import.success.message"
        return L10n.format(key, locale: locale, formatRestoredFields(preview.restoredFields))
    }

    private func presentBackupNotice(title: String, message: String, offersReconnect: Bool = false) {
        backupNoticeTitle = title
        backupNoticeMessage = message
        backupNoticeOffersReconnect = offersReconnect
        showBackupNotice = true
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
            if vpn.hasPendingConfigChanges && vpn.isConnected {
                PendingBanner()
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
            }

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
    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.locale) private var locale

    enum UpstreamProbeFailure: Equatable {
        case unreachable
        case noResponse
        case raw(String)

        func message(locale: Locale) -> String {
            switch self {
            case .unreachable:
                return L10n.string("dns.probe.unreachable", locale: locale)
            case .noResponse:
                return L10n.string("dns.probe.noResponse", locale: locale)
            case .raw(let text):
                return text
            }
        }
    }

    enum UpstreamProbeState: Equatable {
        case running
        case ok(Int64)
        case failed(UpstreamProbeFailure, hint: String? = nil)
    }

    @State private var bootstrap = ""
    @State private var bootstrapError: String?
    @State private var editorRequest: EditorRequest?
    @State private var showLastUpstreamDialog = false
    @State private var probeStates: [String: UpstreamProbeState] = [:]
    @State private var probingAll = false

    private var savedBootstrapText: String {
        vpn.settings.bootstrapDNS.joined(separator: ", ")
    }

    private var hasUnsavedBootstrapChanges: Bool {
        bootstrap != savedBootstrapText
    }

    private var canSaveBootstrap: Bool {
        hasUnsavedBootstrapChanges
            && SettingsValidator.validateBootstrapDNSList(bootstrap, locale: locale).isValid
    }

    var body: some View {
        List {
            if vpn.hasPendingConfigChanges && vpn.isConnected {
                PendingBanner()
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
            }

            Section { presets } header: { SectionTitle(L10n.string("dns.section.presets", locale: locale)) }
            Section {
                ForEach(Array(vpn.settings.nameservers.enumerated()), id: \.offset) { index, server in
                    HStack(alignment: .top, spacing: 10) {
                        Button {
                            editorRequest = EditorRequest(index: index, initialValue: server)
                        } label: {
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 8) {
                                    Text(kind(server))
                                        .font(.caption2.weight(.bold).monospaced())
                                        .foregroundStyle(Theme.secondary)
                                        .frame(width: 30, alignment: .leading)
                                    Text(server)
                                        .font(.footnote.monospaced())
                                        .foregroundStyle(Color.primary)
                                        .lineLimit(1).truncationMode(.middle)
                                }
                                if let state = probeStates[server] {
                                    switch state {
                                    case .running:
                                        Text(L10n.string("dns.probe.running", locale: locale))
                                            .font(.caption2)
                                            .foregroundStyle(Theme.secondary)
                                    case .ok(let ms):
                                        Text("\(ms) ms")
                                            .font(.caption2.monospacedDigit())
                                            .foregroundStyle(Theme.success)
                                    case .failed(let failure, let hint):
                                        Text(failure.message(locale: locale))
                                            .font(.caption2)
                                            .foregroundStyle(Theme.danger)
                                            .fixedSize(horizontal: false, vertical: true)
                                        if let hint, !hint.isEmpty {
                                            Text(hint)
                                                .font(.caption2)
                                                .foregroundStyle(Theme.secondary)
                                                .fixedSize(horizontal: false, vertical: true)
                                        }
                                    }
                                }
                            }
                        }
                        .buttonStyle(.plain)
                        Spacer(minLength: 8)
                        Button {
                            probeUpstream(server)
                        } label: {
                            if case .running = probeStates[server] {
                                ProgressView().controlSize(.small)
                            } else {
                                Image(systemName: "gauge.with.dots.needle.67percent")
                                    .foregroundStyle(Theme.accent)
                            }
                        }
                        .buttonStyle(.borderless)
                        .disabled({
                            if case .running = probeStates[server] { return true }
                            return false
                        }())
                    }
                }
                .onDelete(perform: handleDeleteUpstreams)
                Button {
                    probeAllUpstreams()
                } label: {
                    HStack {
                        Label(L10n.string("dns.action.probeAll", locale: locale), systemImage: "speedometer")
                        Spacer()
                        if probingAll { ProgressView().controlSize(.small) }
                    }
                }
                .disabled(probingAll || vpn.settings.nameservers.isEmpty)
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
                HStack {
                    Button(L10n.string("action.revert", locale: locale), action: revertBootstrap)
                        .buttonStyle(.borderless)
                        .foregroundStyle(hasUnsavedBootstrapChanges ? Theme.secondary : Theme.secondary.opacity(0.4))
                        .disabled(!hasUnsavedBootstrapChanges)
                    Spacer()
                    Button(L10n.string("action.save", locale: locale), action: saveBootstrap)
                        .buttonStyle(.borderless)
                        .foregroundStyle(canSaveBootstrap ? Theme.accent : Theme.accent.opacity(0.4))
                        .disabled(!canSaveBootstrap)
                }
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
            ValidatedTextEditorSheet<String>(
                title: L10n.string(
                    request.index == nil ? "dns.action.addUpstream" : "dns.action.editUpstream",
                    locale: locale
                ),
                sectionHeader: L10n.string("dnsEditor.sectionHeader", locale: locale),
                placeholder: "https://dns.alidns.com/dns-query",
                initialText: request.initialValue,
                footerHint: SettingsValidator.dnsFormatHint(locale: locale),
                inputStyle: .monospaced(.URL),
                validate: { raw, locale in
                    .from(SettingsValidator.validateDNSUpstream(raw, locale: locale))
                },
                onSave: { value in
                    vpn.updateSettings { s in
                        if let i = request.index, i < s.nameservers.count {
                            s.nameservers[i] = value
                        } else {
                            s.nameservers.append(value)
                        }
                    }
                }
            )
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
            s.nameservers.removeSafely(at: offsets)
        }
    }

    private func revertBootstrap() {
        bootstrap = savedBootstrapText
        bootstrapError = nil
    }

    private func saveBootstrap() {
        let validation = SettingsValidator.validateBootstrapDNSList(bootstrap, locale: locale)
        bootstrapError = validation.errorMessage
        guard validation.isValid else { return }
        let resolved = validation.entries.isEmpty ? SnirectSettings.defaultBootstrapDNS : validation.entries
        vpn.updateSettings {
            $0.bootstrapDNS = resolved
        }
        bootstrap = resolved.joined(separator: ", ")
    }

    static func probeState(for result: DNSProbeResult) -> UpstreamProbeState {
        if result.ok {
            return .ok(result.durationMs)
        }
        let rawMsg = result.error.isEmpty ? result.category : result.error
        let trimmedHint = result.hint.trimmingCharacters(in: .whitespacesAndNewlines)
        return .failed(
            rawMsg.isEmpty ? .unreachable : .raw(rawMsg),
            hint: trimmedHint.isEmpty ? nil : trimmedHint
        )
    }

    static func resolvedProbeStates(
        for servers: [String],
        summary: DNSProbeSummary
    ) -> [String: UpstreamProbeState] {
        let resultsByUpstream = Dictionary(
            summary.results.map { ($0.upstream, $0) },
            uniquingKeysWith: { first, _ in first }
        )
        let fallbackFailure: UpstreamProbeFailure = summary.error.isEmpty ? .noResponse : .raw(summary.error)
        var resolved: [String: UpstreamProbeState] = [:]
        resolved.reserveCapacity(servers.count)
        for server in servers {
            if let res = resultsByUpstream[server] {
                resolved[server] = probeState(for: res)
            } else {
                resolved[server] = .failed(fallbackFailure, hint: nil)
            }
        }
        return resolved
    }

    private func probeUpstream(_ server: String) {
        probeStates[server] = .running
        var probeSettings = vpn.settings
        probeSettings.nameservers = [server]
        let configJSON = probeSettings.toConfigJSON()
        Task.detached(priority: .userInitiated) {
            let summary = SnirectCoreBridge.probeDNS(configJSON: configJSON)
            await MainActor.run {
                if let res = summary.results.first {
                    probeStates[server] = Self.probeState(for: res)
                } else {
                    probeStates[server] = .failed(summary.error.isEmpty ? .noResponse : .raw(summary.error), hint: nil)
                }
            }
        }
    }

    private func probeAllUpstreams() {
        guard !probingAll else { return }
        probingAll = true
        let servers = vpn.settings.nameservers
        for s in servers {
            probeStates[s] = .running
        }
        let configJSON = vpn.settings.toConfigJSON()
        Task.detached(priority: .userInitiated) {
            let summary = SnirectCoreBridge.probeDNS(configJSON: configJSON)
            await MainActor.run {
                let resolved = Self.resolvedProbeStates(for: servers, summary: summary)
                for (server, state) in resolved {
                    probeStates[server] = state
                }
                probingAll = false
            }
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

private struct EditorRequest: Identifiable {
    let id = UUID()
    let index: Int?
    let initialValue: String
}

fileprivate extension Array {
    mutating func removeSafely(at offsets: IndexSet) {
        for index in offsets.sorted(by: >) where index < count {
            remove(at: index)
        }
    }
}

private enum EditorInputStyle {
    case numeric
    case monospaced(UIKeyboardType)
}

private struct ValidatedEditorOutcome<Value> {
    let value: Value?
    let errorMessage: String?

    var isValid: Bool { value != nil }

    static func valid(_ value: Value) -> Self {
        Self(value: value, errorMessage: nil)
    }

    static func invalid(_ message: String?) -> Self {
        Self(value: nil, errorMessage: message)
    }
}

extension ValidatedEditorOutcome where Value == String {
    fileprivate static func from(_ result: StringValidationResult) -> Self {
        if result.isValid, let normalized = result.normalized {
            return .valid(normalized)
        }
        return .invalid(result.errorMessage)
    }
}

private struct ValidatedTextEditorSheet<Value>: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.locale) private var locale
    @FocusState private var isFocused: Bool
    @State private var draft: String

    let title: String
    let sectionHeader: String
    let placeholder: String
    let footerHint: String
    let inputStyle: EditorInputStyle
    let suppressEmptyError: Bool
    let validate: (String, Locale) -> ValidatedEditorOutcome<Value>
    let onSave: (Value) -> Void

    init(
        title: String,
        sectionHeader: String,
        placeholder: String,
        initialText: String,
        footerHint: String,
        inputStyle: EditorInputStyle,
        suppressEmptyError: Bool = true,
        validate: @escaping (String, Locale) -> ValidatedEditorOutcome<Value>,
        onSave: @escaping (Value) -> Void
    ) {
        self.title = title
        self.sectionHeader = sectionHeader
        self.placeholder = placeholder
        _draft = State(initialValue: initialText)
        self.footerHint = footerHint
        self.inputStyle = inputStyle
        self.suppressEmptyError = suppressEmptyError
        self.validate = validate
        self.onSave = onSave
    }

    private var validation: ValidatedEditorOutcome<Value> {
        validate(draft, locale)
    }

    private var displayedError: String? {
        if suppressEmptyError && draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return nil
        }
        return validation.errorMessage
    }

    @ViewBuilder private var inputField: some View {
        switch inputStyle {
        case .numeric:
            TextField(placeholder, text: $draft)
                .keyboardType(.numberPad)
                .monospacedDigit()
        case .monospaced(let keyboardType):
            TextField(placeholder, text: $draft)
                .font(.footnote.monospaced())
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(keyboardType)
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    inputField
                        .focused($isFocused)
                        .submitLabel(.done)
                        .onSubmit(commit)
                } header: {
                    SectionTitle(sectionHeader)
                } footer: {
                    if let error = displayedError {
                        Text(error)
                            .foregroundStyle(Theme.danger)
                    } else {
                        Text(footerHint)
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
        guard let value = validation.value else { return }
        onSave(value)
        dismiss()
    }
}

private struct SettingsBackupDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.json] }

    var data: Data

    init(data: Data = Data()) {
        self.data = data
    }

    init(configuration: ReadConfiguration) throws {
        self.data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

// MARK: - Bypass Rules

struct BypassSettingsView: View {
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
            let existing = existingDomains(excluding: request.index)
            ValidatedTextEditorSheet<String>(
                title: L10n.string(
                    request.index == nil ? "bypass.action.addBypassRule" : "bypass.action.editBypassRule",
                    locale: locale
                ),
                sectionHeader: L10n.string("bypassEditor.sectionHeader", locale: locale),
                placeholder: "*.example.com",
                initialText: request.initialValue,
                footerHint: SettingsValidator.bypassFormatHint(locale: locale),
                inputStyle: .monospaced(.URL),
                validate: { raw, locale in
                    let result = SettingsValidator.validateBypassDomain(raw, locale: locale)
                    if let normalized = result.normalized, existing.contains(normalized) {
                        return .invalid(L10n.string("bypass.error.duplicate", locale: locale))
                    }
                    return .from(result)
                },
                onSave: { value in
                    vpn.updateSettings { s in
                        if let i = request.index, i < s.bypassDomains.count {
                            s.bypassDomains[i] = value
                        } else {
                            s.bypassDomains.append(value)
                        }
                    }
                }
            )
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
            s.bypassDomains.removeSafely(at: offsets)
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

// MARK: - Connect On Demand

struct OnDemandSettingsView: View {
    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.locale) private var locale
    @State private var editorRequest: EditorRequest?
    @State private var showCASetup = false

    private var canEnableOnDemand: Bool {
        vpn.caTrustStatus == .trusted
    }

    private var showsSSIDSection: Bool {
        vpn.settings.onDemandEnabled && vpn.settings.onDemandInterface != .cellularOnly
    }

    private var showsSSIDList: Bool {
        showsSSIDSection && vpn.settings.onDemandSSIDMode != .any
    }

    private var showsEmptyAllowlistBanner: Bool {
        showsSSIDList && vpn.settings.isOnDemandPausedForMissingSSIDs
    }

    var body: some View {
        List {
            Section {
                Toggle(L10n.string("onDemand.enable.toggle", locale: locale), isOn: Binding(
                    get: { vpn.settings.onDemandEnabled },
                    set: { enabled in
                        if enabled && !canEnableOnDemand {
                            showCASetup = true
                            return
                        }
                        vpn.updateSettings { $0.onDemandEnabled = enabled }
                    }
                ))
                .disabled(!vpn.settings.onDemandEnabled && !canEnableOnDemand)

                if !canEnableOnDemand {
                    Button {
                        showCASetup = true
                    } label: {
                        Label(
                            L10n.string("onDemand.caRequired.action", locale: locale),
                            systemImage: "exclamationmark.shield"
                        )
                        .foregroundStyle(Theme.warning)
                    }
                }
            } header: {
                SectionTitle(L10n.string("onDemand.section.general", locale: locale))
            } footer: {
                Text(L10n.string(
                    canEnableOnDemand ? "onDemand.enable.footer" : "onDemand.caRequired.footer",
                    locale: locale
                ))
                .foregroundStyle(Theme.secondary)
            }

            if vpn.settings.onDemandEnabled {
                Section {
                    Picker(L10n.string("onDemand.interface.label", locale: locale), selection: Binding(
                        get: { vpn.settings.onDemandInterface },
                        set: { value in vpn.updateSettings { $0.onDemandInterface = value } }
                    )) {
                        ForEach(OnDemandInterface.allCases) { option in
                            Text(option.displayName(locale: locale)).tag(option)
                        }
                    }
                    .tint(Theme.secondary)
                } header: {
                    SectionTitle(L10n.string("onDemand.section.interface", locale: locale))
                } footer: {
                    Text(vpn.settings.onDemandInterface.subtitle(locale: locale))
                        .foregroundStyle(Theme.secondary)
                }
            }

            if showsSSIDSection {
                Section {
                    Picker(L10n.string("onDemand.ssidMode.label", locale: locale), selection: Binding(
                        get: { vpn.settings.onDemandSSIDMode },
                        set: { value in vpn.updateSettings { $0.onDemandSSIDMode = value } }
                    )) {
                        ForEach(OnDemandSSIDMode.allCases) { mode in
                            Text(mode.displayName(locale: locale)).tag(mode)
                        }
                    }
                    .tint(Theme.secondary)

                    if showsSSIDList {
                        if showsEmptyAllowlistBanner {
                            OnDemandPausedBanner(
                                onAddSSID: {
                                    editorRequest = EditorRequest(index: nil, initialValue: "")
                                },
                                onUseAnySSID: {
                                    vpn.updateSettings { $0.onDemandSSIDMode = .any }
                                }
                            )
                            .listRowInsets(EdgeInsets(top: 12, leading: 16, bottom: 12, trailing: 16))
                        }

                        if vpn.settings.onDemandSSIDs.isEmpty {
                            if !showsEmptyAllowlistBanner {
                                Text(L10n.string("onDemand.ssids.empty", locale: locale))
                                    .font(.subheadline)
                                    .foregroundStyle(Theme.secondary)
                            }
                        } else {
                            ForEach(Array(vpn.settings.onDemandSSIDs.enumerated()), id: \.offset) { index, ssid in
                                Button {
                                    editorRequest = EditorRequest(index: index, initialValue: ssid)
                                } label: {
                                    HStack(spacing: 10) {
                                        Image(systemName: "wifi")
                                            .font(.footnote)
                                            .foregroundStyle(Theme.secondary)
                                        Text(ssid)
                                            .font(.footnote.monospaced())
                                            .foregroundStyle(Color.primary)
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                    }
                                }
                            }
                            .onDelete(perform: handleDeleteSSIDs)
                        }

                        if !showsEmptyAllowlistBanner || !vpn.settings.onDemandSSIDs.isEmpty {
                            Button {
                                editorRequest = EditorRequest(index: nil, initialValue: "")
                            } label: {
                                Label(L10n.string("onDemand.action.addSSID", locale: locale), systemImage: "plus")
                            }
                        }
                    }
                } header: {
                    SectionTitle(L10n.string("onDemand.section.ssid", locale: locale))
                } footer: {
                    Text(ssidSectionFooter)
                        .foregroundStyle(Theme.secondary)
                }
            }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle(L10n.string("settings.onDemand", locale: locale))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if showsSSIDList && !vpn.settings.onDemandSSIDs.isEmpty {
                EditButton()
            }
        }
        .task {
            if vpn.caTrustStatus == .unknown {
                await vpn.refreshCATrustStatus()
            }
        }
        .sheet(isPresented: $showCASetup) {
            CASetupSheet()
        }
        .sheet(item: $editorRequest) { request in
            let existing = existingSSIDs(excluding: request.index)
            ValidatedTextEditorSheet<String>(
                title: L10n.string(
                    request.index == nil ? "onDemand.action.addSSIDTitle" : "onDemand.action.editSSIDTitle",
                    locale: locale
                ),
                sectionHeader: L10n.string("onDemand.ssidEditor.sectionHeader", locale: locale),
                placeholder: L10n.string("onDemand.ssidEditor.placeholder", locale: locale),
                initialText: request.initialValue,
                footerHint: SettingsValidator.ssidFormatHint(locale: locale),
                inputStyle: .monospaced(.default),
                validate: { raw, locale in
                    .from(SettingsValidator.validateSSID(raw, existingSSIDs: existing, locale: locale))
                },
                onSave: { value in
                    vpn.updateSettings { s in
                        if let i = request.index, i < s.onDemandSSIDs.count {
                            s.onDemandSSIDs[i] = value
                        } else {
                            s.onDemandSSIDs.append(value)
                        }
                    }
                }
            )
            .presentationDetents([.medium])
        }
    }

    private var ssidSectionFooter: String {
        switch vpn.settings.onDemandSSIDMode {
        case .any:
            return vpn.settings.onDemandSSIDMode.subtitle(locale: locale)
        case .onlySpecific, .exceptSpecific:
            return "\(vpn.settings.onDemandSSIDMode.subtitle(locale: locale)) \(L10n.string("onDemand.ssid.manualEntryNote", locale: locale))"
        }
    }

    private func existingSSIDs(excluding index: Int?) -> Set<String> {
        var result: Set<String> = []
        for (i, entry) in vpn.settings.onDemandSSIDs.enumerated() where i != index {
            result.insert(entry)
        }
        return result
    }

    private func handleDeleteSSIDs(at offsets: IndexSet) {
        vpn.updateSettings { s in
            s.onDemandSSIDs.removeSafely(at: offsets)
        }
    }
}

private struct OnDemandPausedBanner: View {
    @Environment(\.locale) private var locale
    let onAddSSID: () -> Void
    let onUseAnySSID: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.subheadline)
                .foregroundStyle(Theme.warning)
                .padding(.top, 2)

            VStack(alignment: .leading, spacing: 6) {
                Text(L10n.string("onDemand.paused.title", locale: locale))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.primary)

                Text(L10n.string("onDemand.paused.message", locale: locale))
                    .font(.footnote)
                    .foregroundStyle(Theme.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 12) {
                        addSSIDButton
                        useAnySSIDButton
                    }
                    VStack(alignment: .leading, spacing: 10) {
                        addSSIDButton
                        useAnySSIDButton
                    }
                }
                .padding(.top, 4)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(14)
        .background(
            RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                .fill(Theme.card)
                .overlay(
                    RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                        .fill(Theme.warning.opacity(0.08))
                )
        )
        .overlay(
            RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                .strokeBorder(Theme.warning.opacity(0.4), lineWidth: 1)
        )
    }

    private var addSSIDButton: some View {
        Button(action: onAddSSID) {
            Label(L10n.string("onDemand.action.addSSID", locale: locale), systemImage: "plus")
                .font(.subheadline.weight(.medium))
                .foregroundStyle(Theme.buttonText)
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(Theme.buttonFill, in: Capsule())
        }
        .buttonStyle(.plain)
    }

    private var useAnySSIDButton: some View {
        Button(action: onUseAnySSID) {
            Text(L10n.string("onDemand.action.useAnySSID", locale: locale))
                .font(.subheadline.weight(.medium))
                .foregroundStyle(Theme.accent)
                .padding(.horizontal, 4)
                .padding(.vertical, 8)
        }
        .buttonStyle(.plain)
    }
}
