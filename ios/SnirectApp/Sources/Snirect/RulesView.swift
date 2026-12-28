import SnirectCore
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Rules Management Screen

struct RulesSettingsView: View {
    private struct SNIEditorRequest: Identifiable {
        let id = UUID()
        let originalPattern: String?
        let initialPattern: String
        let initialSNI: String
    }

    private struct HostEditorRequest: Identifiable {
        let id = UUID()
        let originalPattern: String?
        let initialPattern: String
        let initialTarget: String
    }

    private struct ExcludeEditorRequest: Identifiable {
        let id = UUID()
        let index: Int?
        let initialPattern: String
    }

    private struct ImportReviewRequest: Identifiable {
        let id = UUID()
        let imported: CustomRulesImportResult
    }

    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.locale) private var locale

    @State private var sniEditorRequest: SNIEditorRequest?
    @State private var hostEditorRequest: HostEditorRequest?
    @State private var excludeEditorRequest: ExcludeEditorRequest?

    @State private var showResetUpstreamConfirm = false
    @State private var showExporter = false
    @State private var exportDocument = CustomRulesDocument()
    @State private var showImporter = false
    @State private var importReviewRequest: ImportReviewRequest?

    @State private var noticeTitle = ""
    @State private var noticeMessage = ""
    @State private var showNotice = false

    private var overlay: CustomRulesOverlay {
        vpn.customRulesSnapshot.overlay
    }

    private var sortedSNIEntries: [CustomRulesSnapshot.SNIEntry] {
        vpn.customRulesSnapshot.sortedSNIEntries
    }

    private var sortedHostEntries: [CustomRulesSnapshot.HostEntry] {
        vpn.customRulesSnapshot.sortedHostEntries
    }

    private var hasCustomRules: Bool {
        !sortedSNIEntries.isEmpty || !sortedHostEntries.isEmpty || !vpn.settings.excludeDomains.isEmpty
    }

    var body: some View {
        List {
            if vpn.hasPendingConfigChanges && vpn.isConnected {
                PendingBanner()
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
            }

            if let notice = vpn.liveReloadNotice {
                LiveReloadNoticeBanner(
                    message: notice,
                    isConnected: vpn.isConnected,
                    isBusy: vpn.isBusy,
                    onReconnect: { vpn.reconnect() },
                    onDismiss: { vpn.dismissLiveReloadNotice() }
                )
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
            }

            upstreamSection
            sniOverridesSection
            hostMappingsSection
            excludedDomainsSection
            importExportSection
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle(L10n.string("settings.rules", locale: locale))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if hasCustomRules {
                EditButton()
            }
        }
        .sheet(item: $sniEditorRequest) { request in
            SNIRuleEditorSheet(
                title: L10n.string(
                    request.originalPattern == nil ? "rules.sni.action.add" : "rules.sni.action.edit",
                    locale: locale
                ),
                initialPattern: request.initialPattern,
                initialSNI: request.initialSNI,
                existingPatterns: existingKeys(in: overlay.alterHostname, excluding: request.originalPattern)
            ) { pattern, sni in
                saveSNIEntry(originalPattern: request.originalPattern, pattern: pattern, sni: sni)
            }
            .presentationDetents([.medium, .large])
        }
        .sheet(item: $hostEditorRequest) { request in
            HostRuleEditorSheet(
                title: L10n.string(
                    request.originalPattern == nil ? "rules.hosts.action.add" : "rules.hosts.action.edit",
                    locale: locale
                ),
                initialPattern: request.initialPattern,
                initialTarget: request.initialTarget,
                existingPatterns: existingKeys(in: overlay.hosts, excluding: request.originalPattern)
            ) { pattern, target in
                saveHostEntry(originalPattern: request.originalPattern, pattern: pattern, target: target)
            }
            .presentationDetents([.medium, .large])
        }
        .sheet(item: $excludeEditorRequest) { request in
            ExcludeDomainEditorSheet(
                title: L10n.string(
                    request.index == nil ? "rules.exclude.action.add" : "rules.exclude.action.edit",
                    locale: locale
                ),
                initialPattern: request.initialPattern,
                existingPatterns: existingExcludes(excluding: request.index)
            ) { pattern in
                saveExcludeEntry(index: request.index, pattern: pattern)
            }
            .presentationDetents([.medium])
        }
        .confirmationDialog(
            L10n.string("rules.upstream.resetConfirm.title", locale: locale),
            isPresented: $showResetUpstreamConfirm,
            titleVisibility: .visible
        ) {
            Button(L10n.string("rules.upstream.action.reset", locale: locale), role: .destructive) {
                Task { await performResetUpstream() }
            }
            Button(L10n.string("action.cancel", locale: locale), role: .cancel) {}
        } message: {
            Text(L10n.string("rules.upstream.resetConfirm.message", locale: locale))
        }
        .fileExporter(
            isPresented: $showExporter,
            document: exportDocument,
            contentType: .json,
            defaultFilename: CustomRulesLimits.defaultFilename
        ) { result in
            switch result {
            case .success:
                presentNotice(
                    title: L10n.string("rules.export.success.title", locale: locale),
                    message: L10n.string("rules.export.success.message", locale: locale)
                )
            case let .failure(error):
                presentNotice(
                    title: L10n.string("rules.export.failed.title", locale: locale),
                    message: error.localizedDescription
                )
            }
        }
        .fileImporter(
            isPresented: $showImporter,
            allowedContentTypes: [.json]
        ) { result in
            handleImportSelection(result)
        }
        .sheet(item: $importReviewRequest) { request in
            ImportRulesReviewSheet(
                imported: request.imported,
                currentSNICount: sortedSNIEntries.count,
                currentHostCount: sortedHostEntries.count,
                currentExcludeCount: vpn.settings.excludeDomains.count
            ) { mode in
                Task { await applyImportedRules(request.imported, mode: mode) }
            }
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
        }
        .alert(noticeTitle, isPresented: $showNotice) {
            Button(L10n.string("action.ok", locale: locale), role: .cancel) {}
        } message: {
            Text(noticeMessage)
        }
    }

    // MARK: - Sections

    private var upstreamSection: some View {
        Section {
            if let meta = vpn.ruleSyncMetadata {
                LabeledContent(L10n.string("rules.upstream.lastSynced", locale: locale)) {
                    Text(formatDate(meta.lastSyncedAt))
                        .foregroundStyle(Theme.secondary)
                        .monospacedDigit()
                }
                if !meta.sourceURL.isEmpty {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(L10n.string("rules.upstream.source", locale: locale))
                            .font(.subheadline)
                            .foregroundStyle(Color.primary)
                        Text(meta.sourceURL)
                            .font(.caption.monospaced())
                            .foregroundStyle(Theme.secondary)
                            .lineLimit(2)
                            .truncationMode(.middle)
                    }
                }
                LabeledContent(L10n.string("rules.upstream.counts", locale: locale)) {
                    Text(
                        L10n.format(
                            "rules.upstream.counts.value",
                            locale: locale,
                            Int64(meta.hostsCount),
                            Int64(meta.alterCount)
                        )
                    )
                    .foregroundStyle(Theme.secondary)
                    .monospacedDigit()
                }
            } else {
                LabeledContent(L10n.string("rules.upstream.status", locale: locale)) {
                    Text(L10n.string("rules.upstream.status.builtin", locale: locale))
                        .foregroundStyle(Theme.secondary)
                }
            }

            Button {
                Task { await performSyncUpstream() }
            } label: {
                HStack {
                    Label(
                        L10n.string("rules.upstream.action.syncNow", locale: locale),
                        systemImage: "arrow.triangle.2.circlepath"
                    )
                    Spacer()
                    if vpn.isRuleOperationInProgress {
                        ProgressView()
                    }
                }
            }
            .disabled(vpn.isRuleOperationInProgress)

            NavigationLink {
                RuleUpdateURLsView()
            } label: {
                HStack {
                    Text(L10n.string("rules.upstream.urls.title", locale: locale))
                        .foregroundStyle(Color.primary)
                    Spacer(minLength: 12)
                    Text(updateURLsSummary)
                        .foregroundStyle(Theme.secondary)
                        .lineLimit(1)
                }
            }

            Button(role: .destructive) {
                showResetUpstreamConfirm = true
            } label: {
                Label(
                    L10n.string("rules.upstream.action.reset", locale: locale),
                    systemImage: "arrow.counterclockwise"
                )
            }
            .disabled(vpn.isRuleOperationInProgress)
        } header: {
            SectionTitle(L10n.string("rules.section.upstream", locale: locale))
        } footer: {
            Text(L10n.string("rules.upstream.footer", locale: locale))
                .foregroundStyle(Theme.secondary)
        }
    }

    private var sniOverridesSection: some View {
        Section {
            if sortedSNIEntries.isEmpty {
                Text(L10n.string("rules.sni.empty", locale: locale))
                    .font(.subheadline)
                    .foregroundStyle(Theme.secondary)
            } else {
                ForEach(sortedSNIEntries, id: \.pattern) { entry in
                    Button {
                        sniEditorRequest = SNIEditorRequest(
                            originalPattern: entry.pattern,
                            initialPattern: entry.pattern,
                            initialSNI: entry.sni
                        )
                    } label: {
                        HStack(spacing: 10) {
                            Text(entry.pattern)
                                .font(.footnote.monospaced())
                                .foregroundStyle(Color.primary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer(minLength: 8)
                            Text(
                                entry.sni.isEmpty
                                    ? L10n.string("rules.sni.stripValue", locale: locale)
                                    : entry.sni
                            )
                            .font(.caption.monospaced())
                            .foregroundStyle(Theme.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        }
                    }
                }
                .onDelete(perform: deleteSNIEntries)
            }

            Button {
                sniEditorRequest = SNIEditorRequest(
                    originalPattern: nil,
                    initialPattern: "",
                    initialSNI: ""
                )
            } label: {
                Label(L10n.string("rules.sni.action.add", locale: locale), systemImage: "plus")
            }
            .disabled(vpn.isRuleOperationInProgress)
        } header: {
            SectionTitle(L10n.string("rules.section.sni", locale: locale))
        } footer: {
            Text(L10n.string("rules.sni.footer", locale: locale))
                .foregroundStyle(Theme.secondary)
        }
    }

    private var hostMappingsSection: some View {
        Section {
            if sortedHostEntries.isEmpty {
                Text(L10n.string("rules.hosts.empty", locale: locale))
                    .font(.subheadline)
                    .foregroundStyle(Theme.secondary)
            } else {
                ForEach(sortedHostEntries, id: \.pattern) { entry in
                    Button {
                        hostEditorRequest = HostEditorRequest(
                            originalPattern: entry.pattern,
                            initialPattern: entry.pattern,
                            initialTarget: entry.target
                        )
                    } label: {
                        HStack(spacing: 10) {
                            Text(entry.pattern)
                                .font(.footnote.monospaced())
                                .foregroundStyle(Color.primary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer(minLength: 8)
                            Text(entry.target)
                                .font(.caption.monospaced())
                                .foregroundStyle(Theme.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                    }
                }
                .onDelete(perform: deleteHostEntries)
            }

            Button {
                hostEditorRequest = HostEditorRequest(
                    originalPattern: nil,
                    initialPattern: "",
                    initialTarget: ""
                )
            } label: {
                Label(L10n.string("rules.hosts.action.add", locale: locale), systemImage: "plus")
            }
            .disabled(vpn.isRuleOperationInProgress)
        } header: {
            SectionTitle(L10n.string("rules.section.hosts", locale: locale))
        } footer: {
            Text(L10n.string("rules.hosts.footer", locale: locale))
                .foregroundStyle(Theme.secondary)
        }
    }

    private var excludedDomainsSection: some View {
        Section {
            if vpn.settings.excludeDomains.isEmpty {
                Text(L10n.string("rules.exclude.empty", locale: locale))
                    .font(.subheadline)
                    .foregroundStyle(Theme.secondary)
            } else {
                ForEach(Array(vpn.settings.excludeDomains.enumerated()), id: \.offset) { index, pattern in
                    Button {
                        excludeEditorRequest = ExcludeEditorRequest(
                            index: index,
                            initialPattern: pattern
                        )
                    } label: {
                        Text(pattern)
                            .font(.footnote.monospaced())
                            .foregroundStyle(Color.primary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                .onDelete(perform: deleteExcludeEntries)
            }

            Button {
                excludeEditorRequest = ExcludeEditorRequest(
                    index: nil,
                    initialPattern: ""
                )
            } label: {
                Label(L10n.string("rules.exclude.action.add", locale: locale), systemImage: "plus")
            }
            .disabled(vpn.isRuleOperationInProgress)
        } header: {
            SectionTitle(L10n.string("rules.section.exclude", locale: locale))
        } footer: {
            Text(L10n.string("rules.exclude.footer", locale: locale))
                .foregroundStyle(Theme.secondary)
        }
    }

    private var importExportSection: some View {
        Section {
            Button {
                showImporter = true
            } label: {
                Label(L10n.string("rules.import.action", locale: locale), systemImage: "square.and.arrow.down")
            }
            .disabled(vpn.isRuleOperationInProgress)

            Button {
                exportCustomRules()
            } label: {
                Label(L10n.string("rules.export.action", locale: locale), systemImage: "square.and.arrow.up")
            }
        } header: {
            SectionTitle(L10n.string("rules.section.importExport", locale: locale))
        } footer: {
            Text(L10n.string("rules.importExport.footer", locale: locale))
                .foregroundStyle(Theme.secondary)
        }
    }

    // MARK: - Actions

    private var updateURLsSummary: String {
        let count = vpn.settings.ruleUpdateURLs.count
        if count == 0 {
            return L10n.string("rules.upstream.urls.default", locale: locale)
        }
        let key = count == 1 ? "rules.upstream.urls.count.one" : "rules.upstream.urls.count.other"
        return L10n.format(key, locale: locale, Int64(count))
    }

    private func formatDate(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = locale
        formatter.dateStyle = .short
        formatter.timeStyle = .short
        return formatter.string(from: date)
    }

    private func existingKeys(in dict: [String: String], excluding original: String?) -> Set<String> {
        var result = Set(dict.keys.map { $0.lowercased() })
        if let original {
            result.remove(original.lowercased())
        }
        return result
    }

    private func existingExcludes(excluding index: Int?) -> Set<String> {
        var result: Set<String> = []
        for (i, entry) in vpn.settings.excludeDomains.enumerated() where i != index {
            result.insert(entry.lowercased())
        }
        return result
    }

    private func saveSNIEntry(originalPattern: String?, pattern: String, sni: String) {
        var nextAlter = overlay.alterHostname
        if let originalPattern, originalPattern != pattern {
            nextAlter.removeValue(forKey: originalPattern)
        }
        nextAlter[pattern] = sni
        persistOverlayChanges(alterHostname: nextAlter, hosts: overlay.hosts)
    }

    private func deleteSNIEntries(at offsets: IndexSet) {
        let current = sortedSNIEntries
        var nextAlter = overlay.alterHostname
        for i in offsets where i < current.count {
            nextAlter.removeValue(forKey: current[i].pattern)
        }
        persistOverlayChanges(alterHostname: nextAlter, hosts: overlay.hosts)
    }

    private func saveHostEntry(originalPattern: String?, pattern: String, target: String) {
        var nextHosts = overlay.hosts
        if let originalPattern, originalPattern != pattern {
            nextHosts.removeValue(forKey: originalPattern)
        }
        nextHosts[pattern] = target
        persistOverlayChanges(alterHostname: overlay.alterHostname, hosts: nextHosts)
    }

    private func deleteHostEntries(at offsets: IndexSet) {
        let current = sortedHostEntries
        var nextHosts = overlay.hosts
        for i in offsets where i < current.count {
            nextHosts.removeValue(forKey: current[i].pattern)
        }
        persistOverlayChanges(alterHostname: overlay.alterHostname, hosts: nextHosts)
    }

    private func saveExcludeEntry(index: Int?, pattern: String) {
        Task {
            let outcome = await vpn.saveRuleSettingsAndReload { s in
                if let i = index, i < s.excludeDomains.count {
                    s.excludeDomains[i] = pattern
                } else {
                    s.excludeDomains.append(pattern)
                }
            }
            handleOperationOutcome(outcome)
        }
    }

    private func deleteExcludeEntries(at offsets: IndexSet) {
        Task {
            let outcome = await vpn.saveRuleSettingsAndReload { s in
                for i in offsets.sorted(by: >) where i < s.excludeDomains.count {
                    s.excludeDomains.remove(at: i)
                }
            }
            handleOperationOutcome(outcome)
        }
    }

    private func persistOverlayChanges(alterHostname: [String: String], hosts: [String: String]) {
        do {
            let encoded = try CustomRulesCodec.encodeForSettings(
                alterHostname: alterHostname,
                hosts: hosts,
                locale: locale
            )
            Task {
                let outcome = await vpn.saveRuleSettingsAndReload { s in
                    s.customRulesJSON = encoded
                }
                handleOperationOutcome(outcome)
            }
        } catch {
            presentNotice(
                title: L10n.string("rules.error.saveFailed.title", locale: locale),
                message: localizedRulesError(error)
            )
        }
    }

    private func performSyncUpstream() async {
        let outcome = await vpn.syncUpstreamRules()
        switch outcome {
        case let .syncedLive(meta, _):
            presentNotice(
                title: L10n.string("rules.upstream.syncSuccess.title", locale: locale),
                message: L10n.format(
                    "rules.upstream.syncSuccess.live",
                    locale: locale,
                    Int64(meta.hostsCount),
                    Int64(meta.alterCount)
                )
            )
        case let .syncedOffline(meta, _):
            presentNotice(
                title: L10n.string("rules.upstream.syncSuccess.title", locale: locale),
                message: L10n.format(
                    "rules.upstream.syncSuccess.offline",
                    locale: locale,
                    Int64(meta.hostsCount),
                    Int64(meta.alterCount)
                )
            )
        case .syncedNeedsReconnect:
            // Non-blocking notice banner is already displayed via vpn.liveReloadNotice.
            break
        case let .failed(message):
            presentNotice(
                title: L10n.string("rules.upstream.syncFailed.title", locale: locale),
                message: message
            )
        }
    }

    private func performResetUpstream() async {
        let outcome = await vpn.resetUpstreamRules()
        switch outcome {
        case .appliedLive:
            presentNotice(
                title: L10n.string("rules.upstream.resetSuccess.title", locale: locale),
                message: L10n.string("rules.upstream.resetSuccess.live", locale: locale)
            )
        case .savedOffline:
            presentNotice(
                title: L10n.string("rules.upstream.resetSuccess.title", locale: locale),
                message: L10n.string("rules.upstream.resetSuccess.offline", locale: locale)
            )
        case .savedNeedsReconnect:
            break
        case let .failed(message):
            presentNotice(
                title: L10n.string("rules.upstream.resetFailed.title", locale: locale),
                message: message
            )
        }
    }

    private func exportCustomRules() {
        do {
            let data = try CustomRulesCodec.exportJSONData(
                customRulesJSON: vpn.settings.customRulesJSON,
                excludeDomains: vpn.settings.excludeDomains,
                locale: locale
            )
            exportDocument = CustomRulesDocument(data: data)
            showExporter = true
        } catch {
            presentNotice(
                title: L10n.string("rules.export.failed.title", locale: locale),
                message: localizedRulesError(error)
            )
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
               fileSize > CustomRulesLimits.maxPayloadBytes
            {
                throw CustomRulesError.payloadTooLarge(
                    actualBytes: fileSize,
                    maxBytes: CustomRulesLimits.maxPayloadBytes
                )
            }

            let data = try Data(contentsOf: url)
            let parsed = try CustomRulesCodec.parseAndValidate(data: data, locale: locale)
            importReviewRequest = ImportReviewRequest(imported: parsed)
        } catch {
            presentNotice(
                title: L10n.string("rules.import.failed.title", locale: locale),
                message: localizedRulesError(error)
            )
        }
    }

    private func applyImportedRules(_ imported: CustomRulesImportResult, mode: CustomRulesImportMode) async {
        do {
            let application = try CustomRulesCodec.applyImport(
                existingCustomRulesJSON: vpn.settings.customRulesJSON,
                existingExcludeDomains: vpn.settings.excludeDomains,
                imported: imported.overlay,
                mode: mode,
                locale: locale
            )
            let outcome = await vpn.saveRuleSettingsAndReload { s in
                s.customRulesJSON = application.customRulesJSON
                s.excludeDomains = application.excludeDomains
            }
            switch outcome {
            case .appliedLive, .savedOffline:
                presentNotice(
                    title: L10n.string("rules.import.success.title", locale: locale),
                    message: importPreviewMessage(imported)
                )
            case .savedNeedsReconnect:
                break
            case let .failed(message):
                presentNotice(
                    title: L10n.string("rules.import.failed.title", locale: locale),
                    message: message
                )
            }
        } catch {
            presentNotice(
                title: L10n.string("rules.import.failed.title", locale: locale),
                message: localizedRulesError(error)
            )
        }
    }

    private func localizedRulesError(_ error: Error) -> String {
        if let rulesError = error as? CustomRulesError {
            return rulesError.localizedDescription(locale: locale)
        }
        return error.localizedDescription
    }

    private func importPreviewMessage(_ imported: CustomRulesImportResult) -> String {
        let formatName = L10n.string(
            imported.format == .cealingHost ? "rules.import.format.cealing" : "rules.import.format.snirect",
            locale: locale
        )
        return L10n.format(
            "rules.import.confirm.message",
            locale: locale,
            formatName,
            Int64(imported.overlay.alterHostname.count),
            Int64(imported.overlay.hosts.count),
            Int64(imported.overlay.exclude.count)
        )
    }

    private func handleOperationOutcome(_ outcome: RuleOperationOutcome) {
        if case let .failed(message) = outcome {
            presentNotice(
                title: L10n.string("rules.error.saveFailed.title", locale: locale),
                message: message
            )
        }
    }

    private func presentNotice(title: String, message: String) {
        noticeTitle = title
        noticeMessage = message
        showNotice = true
    }
}

// MARK: - Live Reload Notice Banner

private struct LiveReloadNoticeBanner: View {
    @Environment(\.locale) private var locale

    let message: String
    let isConnected: Bool
    let isBusy: Bool
    let onReconnect: () -> Void
    let onDismiss: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(Theme.warning)
            VStack(alignment: .leading, spacing: 2) {
                Text(L10n.string("rules.notice.title", locale: locale))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.primary)
                Text(message)
                    .font(.caption)
                    .foregroundStyle(Theme.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            if isConnected {
                Button(L10n.string("action.reconnect", locale: locale), action: onReconnect)
                    .buttonStyle(SecondaryButtonStyle())
                    .disabled(isBusy)
            }

            Button {
                onDismiss()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.secondary)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(L10n.string("action.dismiss", locale: locale))
        }
        .padding(14)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                .strokeBorder(Theme.warning.opacity(0.4), lineWidth: 1)
        )
    }
}

// MARK: - Custom Rule Update URLs

struct RuleUpdateURLsView: View {
    private struct EditorRequest: Identifiable {
        let id = UUID()
        let index: Int?
        let initialValue: String
    }

    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.locale) private var locale
    @State private var editorRequest: EditorRequest?
    @State private var errorMessage: String?

    var body: some View {
        List {
            if vpn.hasPendingConfigChanges && vpn.isConnected {
                PendingBanner()
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
            }

            if let notice = vpn.liveReloadNotice {
                LiveReloadNoticeBanner(
                    message: notice,
                    isConnected: vpn.isConnected,
                    isBusy: vpn.isBusy,
                    onReconnect: { vpn.reconnect() },
                    onDismiss: { vpn.dismissLiveReloadNotice() }
                )
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
            }

            Section {
                if vpn.settings.ruleUpdateURLs.isEmpty {
                    Text(L10n.string("rules.upstream.urls.empty", locale: locale))
                        .font(.subheadline)
                        .foregroundStyle(Theme.secondary)
                } else {
                    ForEach(Array(vpn.settings.ruleUpdateURLs.enumerated()), id: \.offset) { index, url in
                        Button {
                            editorRequest = EditorRequest(index: index, initialValue: url)
                        } label: {
                            Text(url)
                                .font(.footnote.monospaced())
                                .foregroundStyle(Color.primary)
                                .lineLimit(2)
                                .truncationMode(.middle)
                        }
                    }
                    .onDelete(perform: deleteURLs)
                }

                Button {
                    editorRequest = EditorRequest(index: nil, initialValue: "")
                } label: {
                    Label(L10n.string("rules.upstream.urls.action.add", locale: locale), systemImage: "plus")
                }
                .disabled(vpn.isRuleOperationInProgress)
            } header: {
                SectionTitle(L10n.string("rules.upstream.urls.section.custom", locale: locale))
            } footer: {
                Text(L10n.string("rules.upstream.urls.footer", locale: locale))
                    .foregroundStyle(Theme.secondary)
            }

            Section {
                ForEach(CustomRulesLimits.defaultUpstreamURLs, id: \.self) { url in
                    Text(url)
                        .font(.caption.monospaced())
                        .foregroundStyle(Theme.secondary)
                        .lineLimit(2)
                        .truncationMode(.middle)
                }
            } header: {
                SectionTitle(L10n.string("rules.upstream.urls.section.builtin", locale: locale))
            }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle(L10n.string("rules.upstream.urls.title", locale: locale))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if !vpn.settings.ruleUpdateURLs.isEmpty {
                EditButton()
            }
        }
        .sheet(item: $editorRequest) { request in
            RuleUpdateURLEditorSheet(
                title: L10n.string(
                    request.index == nil ? "rules.upstream.urls.action.add" : "rules.upstream.urls.action.edit",
                    locale: locale
                ),
                initialValue: request.initialValue,
                existingURLs: existingURLs(excluding: request.index)
            ) { url in
                Task {
                    let outcome = await vpn.saveRuleSettingsAndReload { s in
                        if let i = request.index, i < s.ruleUpdateURLs.count {
                            s.ruleUpdateURLs[i] = url
                        } else {
                            s.ruleUpdateURLs.append(url)
                        }
                    }
                    handleOperationOutcome(outcome)
                }
            }
            .presentationDetents([.medium])
        }
        .alert(
            L10n.string("rules.error.saveFailed.title", locale: locale),
            isPresented: Binding(
                get: { errorMessage != nil },
                set: { if !$0 { errorMessage = nil } }
            )
        ) {
            Button(L10n.string("action.ok", locale: locale), role: .cancel) {
                errorMessage = nil
            }
        } message: {
            Text(errorMessage ?? "")
        }
    }

    private func existingURLs(excluding index: Int?) -> Set<String> {
        var result: Set<String> = []
        for (i, entry) in vpn.settings.ruleUpdateURLs.enumerated() where i != index {
            result.insert(entry.lowercased())
        }
        return result
    }

    private func deleteURLs(at offsets: IndexSet) {
        Task {
            let outcome = await vpn.saveRuleSettingsAndReload { s in
                for i in offsets.sorted(by: >) where i < s.ruleUpdateURLs.count {
                    s.ruleUpdateURLs.remove(at: i)
                }
            }
            handleOperationOutcome(outcome)
        }
    }

    private func handleOperationOutcome(_ outcome: RuleOperationOutcome) {
        if case let .failed(message) = outcome {
            errorMessage = message
        }
    }
}

// MARK: - Import Rules Review Sheet

private struct ImportRulesReviewSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.locale) private var locale
    @State private var selectedMode: CustomRulesImportMode = .replaceAll

    let imported: CustomRulesImportResult
    let currentSNICount: Int
    let currentHostCount: Int
    let currentExcludeCount: Int
    let onApply: (CustomRulesImportMode) -> Void

    private var formatName: String {
        L10n.string(
            imported.format == .cealingHost ? "rules.import.format.cealing" : "rules.import.format.snirect",
            locale: locale
        )
    }

    private var modeFooterText: String {
        switch selectedMode {
        case .replaceAll:
            if imported.overlay.exclude.isEmpty && currentExcludeCount > 0 {
                return L10n.string("rules.import.mode.replaceAll.footerClearsExclude", locale: locale)
            }
            return L10n.string("rules.import.mode.replaceAll.footer", locale: locale)
        case .merge:
            if imported.overlay.exclude.isEmpty {
                return L10n.string("rules.import.mode.merge.footerKeepsExclude", locale: locale)
            }
            return L10n.string("rules.import.mode.merge.footer", locale: locale)
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Picker(
                        L10n.string("rules.import.mode.section", locale: locale),
                        selection: $selectedMode
                    ) {
                        Text(L10n.string("rules.import.mode.replaceAll", locale: locale))
                            .tag(CustomRulesImportMode.replaceAll)
                        Text(L10n.string("rules.import.mode.merge", locale: locale))
                            .tag(CustomRulesImportMode.merge)
                    }
                    .pickerStyle(.segmented)
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                } header: {
                    SectionTitle(L10n.string("rules.import.mode.section", locale: locale))
                } footer: {
                    Text(modeFooterText)
                        .foregroundStyle(Theme.secondary)
                }

                Section {
                    LabeledContent(L10n.string("rules.import.summary.format", locale: locale)) {
                        Text(formatName)
                            .foregroundStyle(Theme.secondary)
                    }
                    LabeledContent(L10n.string("rules.import.summary.sni", locale: locale)) {
                        Text(countSummary(incoming: imported.overlay.alterHostname.count, current: currentSNICount))
                            .foregroundStyle(Theme.secondary)
                            .monospacedDigit()
                    }
                    LabeledContent(L10n.string("rules.import.summary.hosts", locale: locale)) {
                        Text(countSummary(incoming: imported.overlay.hosts.count, current: currentHostCount))
                            .foregroundStyle(Theme.secondary)
                            .monospacedDigit()
                    }
                    LabeledContent(L10n.string("rules.import.summary.exclude", locale: locale)) {
                        Text(countSummary(incoming: imported.overlay.exclude.count, current: currentExcludeCount))
                            .foregroundStyle(Theme.secondary)
                            .monospacedDigit()
                    }
                } header: {
                    SectionTitle(L10n.string("rules.import.summary.section", locale: locale))
                } footer: {
                    Text(L10n.string("rules.import.summary.footer", locale: locale))
                        .foregroundStyle(Theme.secondary)
                }
            }
            .scrollContentBackground(.hidden)
            .background(Theme.background)
            .navigationTitle(L10n.string("rules.import.confirm.title", locale: locale))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n.string("action.cancel", locale: locale)) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L10n.string("rules.import.action.replace", locale: locale)) {
                        let mode = selectedMode
                        dismiss()
                        onApply(mode)
                    }
                    .fontWeight(.semibold)
                }
            }
        }
    }

    private func countSummary(incoming: Int, current: Int) -> String {
        L10n.format(
            "rules.import.summary.count",
            locale: locale,
            Int64(incoming),
            Int64(current)
        )
    }
}

// MARK: - Modal Editor Sheets

private struct SNIRuleEditorSheet: View {
    private enum Field: Hashable {
        case pattern
        case sni
    }

    @Environment(\.dismiss) private var dismiss
    @Environment(\.locale) private var locale
    @FocusState private var focusedField: Field?

    @State private var patternDraft: String
    @State private var sniDraft: String

    let title: String
    let existingPatterns: Set<String>
    let onSave: (String, String) -> Void

    init(
        title: String,
        initialPattern: String,
        initialSNI: String,
        existingPatterns: Set<String>,
        onSave: @escaping (String, String) -> Void
    ) {
        self.title = title
        self.existingPatterns = existingPatterns
        _patternDraft = State(initialValue: initialPattern)
        _sniDraft = State(initialValue: initialSNI)
        self.onSave = onSave
    }

    private var patternValidation: RuleFieldValidationResult {
        SettingsValidator.validateRuleHostPattern(patternDraft, locale: locale)
    }

    private var sniValidation: RuleFieldValidationResult {
        SettingsValidator.validateSNITarget(sniDraft, locale: locale)
    }

    private var isDuplicate: Bool {
        guard let norm = patternValidation.normalized else { return false }
        return existingPatterns.contains(norm)
    }

    private var canSave: Bool {
        patternValidation.isValid && sniValidation.isValid && !isDuplicate
    }

    private var patternError: String? {
        if isDuplicate {
            return L10n.string("rules.error.duplicatePattern", locale: locale)
        }
        if !patternDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !patternValidation.isValid {
            return patternValidation.errorMessage
        }
        return nil
    }

    private var sniError: String? {
        if !sniDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !sniValidation.isValid {
            return sniValidation.errorMessage
        }
        return nil
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField(L10n.string("rules.field.pattern.placeholder", locale: locale), text: $patternDraft)
                        .font(.body.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($focusedField, equals: .pattern)
                        .submitLabel(.next)
                        .onSubmit { focusedField = .sni }

                    if let patternError {
                        Text(patternError)
                            .font(.caption)
                            .foregroundStyle(Theme.danger)
                    }
                } header: {
                    SectionTitle(L10n.string("rules.field.pattern.label", locale: locale))
                }

                Section {
                    TextField(L10n.string("rules.field.sni.placeholder", locale: locale), text: $sniDraft)
                        .font(.body.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($focusedField, equals: .sni)
                        .submitLabel(.done)
                        .onSubmit(commit)

                    if let sniError {
                        Text(sniError)
                            .font(.caption)
                            .foregroundStyle(Theme.danger)
                    }
                } header: {
                    SectionTitle(L10n.string("rules.field.sni.label", locale: locale))
                } footer: {
                    Text(L10n.string("rules.field.sni.footer", locale: locale))
                        .foregroundStyle(Theme.secondary)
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
                        .fontWeight(.semibold)
                        .disabled(!canSave)
                }
            }
            .onAppear { focusedField = .pattern }
        }
    }

    private func commit() {
        guard let pattern = patternValidation.normalized,
              let sni = sniValidation.normalized,
              !isDuplicate
        else { return }
        onSave(pattern, sni)
        dismiss()
    }
}

private struct HostRuleEditorSheet: View {
    private enum Field: Hashable {
        case pattern
        case target
    }

    @Environment(\.dismiss) private var dismiss
    @Environment(\.locale) private var locale
    @FocusState private var focusedField: Field?

    @State private var patternDraft: String
    @State private var targetDraft: String

    let title: String
    let existingPatterns: Set<String>
    let onSave: (String, String) -> Void

    init(
        title: String,
        initialPattern: String,
        initialTarget: String,
        existingPatterns: Set<String>,
        onSave: @escaping (String, String) -> Void
    ) {
        self.title = title
        self.existingPatterns = existingPatterns
        _patternDraft = State(initialValue: initialPattern)
        _targetDraft = State(initialValue: initialTarget)
        self.onSave = onSave
    }

    private var patternValidation: RuleFieldValidationResult {
        SettingsValidator.validateRuleHostPattern(patternDraft, locale: locale)
    }

    private var targetValidation: RuleFieldValidationResult {
        SettingsValidator.validateHostTarget(targetDraft, locale: locale)
    }

    private var isDuplicate: Bool {
        guard let norm = patternValidation.normalized else { return false }
        return existingPatterns.contains(norm)
    }

    private var canSave: Bool {
        patternValidation.isValid && targetValidation.isValid && !isDuplicate
    }

    private var patternError: String? {
        if isDuplicate {
            return L10n.string("rules.error.duplicatePattern", locale: locale)
        }
        if !patternDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !patternValidation.isValid {
            return patternValidation.errorMessage
        }
        return nil
    }

    private var targetError: String? {
        if !targetDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !targetValidation.isValid {
            return targetValidation.errorMessage
        }
        return nil
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField(L10n.string("rules.field.pattern.placeholder", locale: locale), text: $patternDraft)
                        .font(.body.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($focusedField, equals: .pattern)
                        .submitLabel(.next)
                        .onSubmit { focusedField = .target }

                    if let patternError {
                        Text(patternError)
                            .font(.caption)
                            .foregroundStyle(Theme.danger)
                    }
                } header: {
                    SectionTitle(L10n.string("rules.field.pattern.label", locale: locale))
                }

                Section {
                    TextField(L10n.string("rules.field.hostTarget.placeholder", locale: locale), text: $targetDraft)
                        .font(.body.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($focusedField, equals: .target)
                        .submitLabel(.done)
                        .onSubmit(commit)

                    if let targetError {
                        Text(targetError)
                            .font(.caption)
                            .foregroundStyle(Theme.danger)
                    }
                } header: {
                    SectionTitle(L10n.string("rules.field.hostTarget.label", locale: locale))
                } footer: {
                    Text(L10n.string("rules.field.hostTarget.footer", locale: locale))
                        .foregroundStyle(Theme.secondary)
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
                        .fontWeight(.semibold)
                        .disabled(!canSave)
                }
            }
            .onAppear { focusedField = .pattern }
        }
    }

    private func commit() {
        guard let pattern = patternValidation.normalized,
              let target = targetValidation.normalized,
              !isDuplicate
        else { return }
        onSave(pattern, target)
        dismiss()
    }
}

private struct ExcludeDomainEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.locale) private var locale
    @FocusState private var isFocused: Bool
    @State private var draft: String

    let title: String
    let existingPatterns: Set<String>
    let onSave: (String) -> Void

    init(
        title: String,
        initialPattern: String,
        existingPatterns: Set<String>,
        onSave: @escaping (String) -> Void
    ) {
        self.title = title
        self.existingPatterns = existingPatterns
        _draft = State(initialValue: initialPattern)
        self.onSave = onSave
    }

    private var validation: RuleFieldValidationResult {
        SettingsValidator.validateRuleHostPattern(draft, locale: locale)
    }

    private var isDuplicate: Bool {
        guard let norm = validation.normalized else { return false }
        return existingPatterns.contains(norm)
    }

    private var canSave: Bool {
        validation.isValid && !isDuplicate
    }

    private var inlineError: String? {
        if isDuplicate {
            return L10n.string("rules.error.duplicatePattern", locale: locale)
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
                    TextField(L10n.string("rules.field.pattern.placeholder", locale: locale), text: $draft)
                        .font(.body.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($isFocused)
                        .submitLabel(.done)
                        .onSubmit(commit)

                    if let inlineError {
                        Text(inlineError)
                            .font(.caption)
                            .foregroundStyle(Theme.danger)
                    }
                } header: {
                    SectionTitle(L10n.string("rules.field.pattern.label", locale: locale))
                } footer: {
                    Text(L10n.string("rules.exclude.footer", locale: locale))
                        .foregroundStyle(Theme.secondary)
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
                        .fontWeight(.semibold)
                        .disabled(!canSave)
                }
            }
            .onAppear { isFocused = true }
        }
    }

    private func commit() {
        guard let pattern = validation.normalized, !isDuplicate else { return }
        onSave(pattern)
        dismiss()
    }
}

private struct RuleUpdateURLEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.locale) private var locale
    @FocusState private var isFocused: Bool
    @State private var draft: String

    let title: String
    let existingURLs: Set<String>
    let onSave: (String) -> Void

    init(
        title: String,
        initialValue: String,
        existingURLs: Set<String>,
        onSave: @escaping (String) -> Void
    ) {
        self.title = title
        self.existingURLs = existingURLs
        _draft = State(initialValue: initialValue)
        self.onSave = onSave
    }

    private var validation: RuleFieldValidationResult {
        SettingsValidator.validateRuleUpdateURL(draft, locale: locale)
    }

    private var isDuplicate: Bool {
        guard let norm = validation.normalized else { return false }
        return existingURLs.contains(norm.lowercased())
    }

    private var canSave: Bool {
        validation.isValid && !isDuplicate
    }

    private var inlineError: String? {
        if isDuplicate {
            return L10n.string("rules.upstream.urls.error.duplicate", locale: locale)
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
                    TextField("https://example.com/Cealing-Host.json", text: $draft)
                        .font(.body.monospaced())
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($isFocused)
                        .submitLabel(.done)
                        .onSubmit(commit)

                    if let inlineError {
                        Text(inlineError)
                            .font(.caption)
                            .foregroundStyle(Theme.danger)
                    }
                } header: {
                    SectionTitle(L10n.string("rules.upstream.urls.field.label", locale: locale))
                } footer: {
                    Text(L10n.string("rules.upstream.urls.footer", locale: locale))
                        .foregroundStyle(Theme.secondary)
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
                        .fontWeight(.semibold)
                        .disabled(!canSave)
                }
            }
            .onAppear { isFocused = true }
        }
    }

    private func commit() {
        guard let url = validation.normalized, !isDuplicate else { return }
        onSave(url)
        dismiss()
    }
}

// MARK: - JSON Export Document

private struct CustomRulesDocument: FileDocument {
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
