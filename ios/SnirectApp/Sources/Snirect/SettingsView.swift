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
        .fileExporter(
            isPresented: $showExporter,
            document: exportDocument,
            contentType: .json,
            defaultFilename: SettingsBackupLimits.defaultFilename
        ) { result in
            switch result {
            case .success:
                presentBackupNotice(
                    title: L10n.string("settings.backup.exportSuccess.title", locale: locale),
                    message: L10n.string("settings.backup.exportSuccess.message", locale: locale)
                )
            case let .failure(error):
                presentBackupNotice(
                    title: L10n.string("settings.backup.exportFailed.title", locale: locale),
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
            L10n.string("settings.backup.importConfirm.title", locale: locale),
            isPresented: $showImportConfirm,
            presenting: pendingImport
        ) { preview in
            Button(L10n.string("settings.backup.importConfirm.action", locale: locale)) {
                vpn.applyImportedSettings(preview.settings)
                pendingImport = nil
                let needsReconnect = vpn.hasPendingConfigChanges && vpn.isConnected
                presentBackupNotice(
                    title: L10n.string("settings.backup.importSuccess.title", locale: locale),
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
            L10n.string("settings.backup.resetConfirm.title", locale: locale),
            isPresented: $showResetConfirm,
            titleVisibility: .visible
        ) {
            Button(L10n.string("settings.backup.resetConfirm.action", locale: locale), role: .destructive) {
                vpn.resetSettingsToDefaults()
                let needsReconnect = vpn.hasPendingConfigChanges && vpn.isConnected
                presentBackupNotice(
                    title: L10n.string("settings.backup.resetSuccess.title", locale: locale),
                    message: L10n.string(
                        needsReconnect
                            ? "settings.backup.resetSuccess.messageReconnect"
                            : "settings.backup.resetSuccess.message",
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
                vpn.settings.rulesSummary(locale: locale)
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
        NavigationLink {
            CertificateHelpView()
        } label: {
            Label(L10n.string("settings.certificate.help", locale: locale), systemImage: "questionmark.circle")
                .foregroundStyle(Color.primary)
        }
    }

    private var caTrustColor: Color {
        switch vpn.caTrustStatus {
        case .trusted: return Theme.success
        case .untrusted, .notGenerated: return Theme.warning
        case .unknown: return Theme.secondary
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
                    title: L10n.string("settings.backup.exportFailed.title", locale: locale),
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
            Label(L10n.string("settings.backup.reset", locale: locale), systemImage: "arrow.counterclockwise")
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
                title: L10n.string("settings.backup.importFailed.title", locale: locale),
                message: backupErrorMessage(error)
            )
        }
    }

    private var resetConfirmationMessage: String {
        let count = vpn.settings.bypassDomains.count
        guard count > 0 else {
            return L10n.string("settings.backup.resetConfirm.message", locale: locale)
        }
        let key = count == 1
            ? "settings.backup.resetConfirm.messageWithCount.one"
            : "settings.backup.resetConfirm.messageWithCount.other"
        return L10n.format(key, locale: locale, Int64(count))
    }

    private func importPreviewMessage(_ preview: SettingsBackupImportPreview) -> String {
        var lines: [String] = []
        if let platform = preview.sourcePlatform {
            lines.append(
                L10n.format("settings.backup.importPreview.platform", locale: locale, platform.uppercased())
            )
        }
        lines.append(L10n.string("settings.backup.importPreview.fieldsHeader", locale: locale))
        lines.append(formatRestoredFields(preview.restoredFields))
        return lines.joined(separator: "\n")
    }

    private func importSuccessMessage(_ preview: SettingsBackupImportPreview, needsReconnect: Bool) -> String {
        let fields = formatRestoredFields(preview.restoredFields)
        let key = needsReconnect
            ? "settings.backup.importSuccess.messageReconnect"
            : "settings.backup.importSuccess.message"
        return L10n.format(key, locale: locale, fields)
    }

    private func formatRestoredFields(_ fields: [String]) -> String {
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
    private struct EditorRequest: Identifiable {
        let id = UUID()
        let index: Int?
        let initialValue: String
    }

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

// MARK: - Connect On Demand

struct OnDemandSettingsView: View {
    private struct EditorRequest: Identifiable {
        let id = UUID()
        let index: Int?
        let initialValue: String
    }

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
                        if vpn.settings.onDemandSSIDs.isEmpty {
                            Text(L10n.string("onDemand.ssids.empty", locale: locale))
                                .font(.subheadline)
                                .foregroundStyle(Theme.secondary)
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

                        Button {
                            editorRequest = EditorRequest(index: nil, initialValue: "")
                        } label: {
                            Label(L10n.string("onDemand.action.addSSID", locale: locale), systemImage: "plus")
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
            SSIDEditorSheet(
                title: L10n.string(
                    request.index == nil ? "onDemand.action.addSSIDTitle" : "onDemand.action.editSSIDTitle",
                    locale: locale
                ),
                initialValue: request.initialValue,
                existingSSIDs: existingSSIDs(excluding: request.index)
            ) { value in
                vpn.updateSettings { s in
                    if let i = request.index, i < s.onDemandSSIDs.count {
                        s.onDemandSSIDs[i] = value
                    } else {
                        s.onDemandSSIDs.append(value)
                    }
                }
            }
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
            for i in offsets.sorted(by: >) where i < s.onDemandSSIDs.count {
                s.onDemandSSIDs.remove(at: i)
            }
        }
    }
}

private struct SSIDEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.locale) private var locale
    @FocusState private var isFocused: Bool
    @State private var draft: String

    let title: String
    let existingSSIDs: Set<String>
    let onSave: (String) -> Void

    init(
        title: String,
        initialValue: String,
        existingSSIDs: Set<String>,
        onSave: @escaping (String) -> Void
    ) {
        self.title = title
        self.existingSSIDs = existingSSIDs
        _draft = State(initialValue: initialValue)
        self.onSave = onSave
    }

    private var validation: SSIDValidationResult {
        SettingsValidator.validateSSID(draft, existingSSIDs: existingSSIDs, locale: locale)
    }

    private var showInlineError: Bool {
        !draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !validation.isValid
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField(L10n.string("onDemand.ssidEditor.placeholder", locale: locale), text: $draft)
                        .font(.footnote.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($isFocused)
                        .submitLabel(.done)
                        .onSubmit(commit)
                } header: {
                    SectionTitle(L10n.string("onDemand.ssidEditor.sectionHeader", locale: locale))
                } footer: {
                    if showInlineError, let error = validation.errorMessage {
                        Text(error)
                            .foregroundStyle(Theme.danger)
                    } else {
                        Text(SettingsValidator.ssidFormatHint(locale: locale))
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
        guard validation.isValid, let normalized = validation.normalized else { return }
        onSave(normalized)
        dismiss()
    }
}
