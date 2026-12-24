import SnirectCore
import SwiftUI

struct DiagnosticsView: View {
    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.locale) private var locale

    private enum ExportError: Equatable {
        case failed
        case raw(String)

        func message(locale: Locale) -> String {
            switch self {
            case .failed:
                return L10n.string("diagnostics.export.failed", locale: locale)
            case .raw(let text):
                return text
            }
        }
    }

    @State private var hostInput = "github.com"
    @State private var isTestingHost = false
    @State private var hostResult: HostTestResult?

    @State private var isExporting = false
    @State private var exportedReportText: String?
    @State private var exportError: ExportError?
    @State private var copiedReport = false

    private let quickDomains = ["github.com", "google.com", "wikipedia.org"]

    var body: some View {
        List {
            Section {
                TextField("example.com", text: $hostInput)
                    .font(.footnote.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.go)
                    .onSubmit { runHostTest(hostInput) }

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(quickDomains, id: \.self) { domain in
                            Button(domain) {
                                runHostTest(domain)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(isTestingHost)
                        }
                    }
                    .padding(.vertical, 2)
                }

                Button {
                    runHostTest(hostInput)
                } label: {
                    HStack {
                        Label(
                            L10n.string(isTestingHost ? "diagnostics.host.testing" : "diagnostics.host.startTest", locale: locale),
                            systemImage: "network"
                        )
                        Spacer()
                        if isTestingHost { ProgressView().controlSize(.small) }
                    }
                }
                .disabled(isTestingHost || hostInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            } header: {
                SectionTitle(L10n.string("diagnostics.section.hostTest", locale: locale))
            }

            if let res = hostResult {
                Section {
                    HStack {
                        Text("\(res.host):\(res.port)")
                            .font(.footnote.weight(.semibold).monospaced())
                        Spacer()
                        Text(L10n.format(
                            res.ok ? "diagnostics.result.pass" : "diagnostics.result.fail",
                            locale: locale,
                            Int64(res.totalDurationMs)
                        ))
                            .font(.caption.weight(.semibold).monospacedDigit())
                            .foregroundStyle(res.ok ? Theme.success : Theme.danger)
                    }

                    if res.stages.isEmpty && !res.ok {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(Theme.danger)
                            Text(
                                res.error.isEmpty
                                    ? L10n.string("diagnostics.host.failed", locale: locale)
                                    : res.error
                            )
                            .font(.caption)
                            .foregroundStyle(Theme.danger)
                        }
                        .padding(.vertical, 2)
                    }

                    ForEach(res.stages) { stage in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Image(systemName: stageIcon(stage))
                                    .foregroundStyle(stageColor(stage))
                                Text(stage.name.uppercased())
                                    .font(.caption.weight(.bold))
                                    .foregroundStyle(stageColor(stage))
                                Spacer()
                                if !stage.skipped {
                                    Text("\(stage.durationMs) ms")
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(Theme.secondary)
                                }
                            }
                            if !stage.detail.isEmpty {
                                Text(stage.detail)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(Theme.secondary)
                            }
                            if !stage.skipped && !stage.ok {
                                if !stage.error.isEmpty {
                                    Text(stage.category.isEmpty ? stage.error : "[\(stage.category)] \(stage.error)")
                                        .font(.caption)
                                        .foregroundStyle(Theme.danger)
                                }
                                if !stage.hint.isEmpty {
                                    Text(stage.hint)
                                        .font(.caption2)
                                        .foregroundStyle(Theme.accent)
                                }
                            }
                        }
                        .padding(.vertical, 2)
                    }
                } header: {
                    SectionTitle(L10n.string("diagnostics.section.results", locale: locale))
                }
            }

            Section {
                Button {
                    generateReport()
                } label: {
                    HStack {
                        Label(
                            L10n.string(isExporting ? "diagnostics.export.generating" : "diagnostics.export.generate", locale: locale),
                            systemImage: "doc.text.magnifyingglass"
                        )
                        Spacer()
                        if isExporting { ProgressView().controlSize(.small) }
                    }
                }
                .disabled(isExporting)

                if let reportText = exportedReportText {
                    ShareLink(
                        item: reportText,
                        subject: Text(L10n.string("diagnostics.export.shareSubject", locale: locale))
                    ) {
                        Label(L10n.string("diagnostics.export.share", locale: locale), systemImage: "square.and.arrow.up")
                    }
                    Button {
                        UIPasteboard.general.string = reportText
                        copiedReport = true
                        Task {
                            try? await Task.sleep(for: .seconds(1.5))
                            copiedReport = false
                        }
                    } label: {
                        HStack {
                            Label(L10n.string("diagnostics.export.copy", locale: locale), systemImage: "doc.on.doc")
                            Spacer()
                            if copiedReport {
                                Image(systemName: "checkmark").foregroundStyle(Theme.success)
                            }
                        }
                    }
                }

                if let exportError {
                    Text(exportError.message(locale: locale))
                        .font(.caption)
                        .foregroundStyle(Theme.danger)
                }
            } header: {
                SectionTitle(L10n.string("diagnostics.section.export", locale: locale))
            } footer: {
                Text(L10n.string("diagnostics.export.footer", locale: locale))
                    .foregroundStyle(Theme.secondary)
            }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle(L10n.string("diagnostics.title", locale: locale))
        .navigationBarTitleDisplayMode(.inline)
    }

    private func runHostTest(_ rawHost: String) {
        let trimmed = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isTestingHost else { return }
        hostInput = trimmed
        isTestingHost = true
        let configJSON = vpn.settings.toConfigJSON()
        Task.detached(priority: .userInitiated) {
            let result = SnirectCoreBridge.testHost(trimmed, configJSON: configJSON)
            await MainActor.run {
                hostResult = result
                isTestingHost = false
            }
        }
    }

    private func generateReport() {
        guard !isExporting else { return }
        isExporting = true
        exportError = nil
        let configJSON = vpn.settings.toConfigJSON()
        let trustStatus = vpn.caTrustStatus.canonicalValue
        let version = VPNManager.displayVersion
        Task {
            let snapshot = await vpn.collectDiagnosticSnapshot()
            let result = await Task.detached(priority: .userInitiated) {
                SnirectCoreBridge.configureSharedDataDir()
                return SnirectCoreBridge.exportDiagnostics(
                    configJSON: configJSON,
                    caTrustStatus: trustStatus,
                    appVersion: version,
                    serviceStatus: snapshot.serviceStatus,
                    recentLogs: snapshot.recentLogs
                )
            }.value
            if result.ok && !result.text.isEmpty {
                exportedReportText = result.text
            } else {
                exportError = result.error.isEmpty ? .failed : .raw(result.error)
            }
            isExporting = false
        }
    }

    private func stageIcon(_ stage: DiagnosticStageResult) -> String {
        if stage.skipped { return "minus.circle" }
        return stage.ok ? "checkmark.circle.fill" : "xmark.circle.fill"
    }

    private func stageColor(_ stage: DiagnosticStageResult) -> Color {
        if stage.skipped { return Theme.secondary }
        return stage.ok ? Theme.success : Theme.danger
    }
}
