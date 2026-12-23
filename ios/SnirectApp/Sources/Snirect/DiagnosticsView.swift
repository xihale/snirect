import SnirectCore
import SwiftUI

struct DiagnosticsView: View {
    @EnvironmentObject private var vpn: VPNManager

    @State private var hostInput = "github.com"
    @State private var isTestingHost = false
    @State private var hostResult: HostTestResult?

    @State private var isExporting = false
    @State private var exportedReportText: String?
    @State private var exportError: String?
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
                        }
                    }
                    .padding(.vertical, 2)
                }

                Button {
                    runHostTest(hostInput)
                } label: {
                    HStack {
                        Label(isTestingHost ? "测试中…" : "开始连通性测试", systemImage: "network")
                        Spacer()
                        if isTestingHost { ProgressView().controlSize(.small) }
                    }
                }
                .disabled(isTestingHost || hostInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            } header: {
                SectionTitle("域名连通性测试")
            }

            if let res = hostResult {
                Section {
                    HStack {
                        Text("\(res.host):\(res.port)")
                            .font(.footnote.weight(.semibold).monospaced())
                        Spacer()
                        Text(res.ok ? "PASS · \(res.totalDurationMs) ms" : "FAIL · \(res.totalDurationMs) ms")
                            .font(.caption.weight(.semibold).monospacedDigit())
                            .foregroundStyle(res.ok ? Theme.success : Theme.danger)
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
                    SectionTitle("测试结果")
                }
            }

            Section {
                Button {
                    generateReport()
                } label: {
                    HStack {
                        Label(isExporting ? "正在生成脱敏报告…" : "生成脱敏诊断报告", systemImage: "doc.text.magnifyingglass")
                        Spacer()
                        if isExporting { ProgressView().controlSize(.small) }
                    }
                }
                .disabled(isExporting)

                if let reportText = exportedReportText {
                    ShareLink(item: reportText, subject: Text("Snirect Diagnostic Report")) {
                        Label("分享诊断报告", systemImage: "square.and.arrow.up")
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
                            Label("复制诊断报告", systemImage: "doc.on.doc")
                            Spacer()
                            if copiedReport {
                                Image(systemName: "checkmark").foregroundStyle(Theme.success)
                            }
                        }
                    }
                }

                if let exportError {
                    Text(exportError)
                        .font(.caption)
                        .foregroundStyle(Theme.danger)
                }
            } header: {
                SectionTitle("诊断报告导出")
            } footer: {
                Text("导出内容已自动脱敏，移除私钥、内部令牌、本地路径与浏览记录。")
                    .foregroundStyle(Theme.secondary)
            }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle("网络诊断")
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
        let trustStatus = vpn.caTrustStatus.displayName
        let version = VPNManager.displayVersion
        Task.detached(priority: .userInitiated) {
            let result = SnirectCoreBridge.exportDiagnostics(
                configJSON: configJSON,
                caTrustStatus: trustStatus,
                appVersion: version
            )
            await MainActor.run {
                if result.ok && !result.text.isEmpty {
                    exportedReportText = result.text
                } else {
                    exportError = result.error.isEmpty ? "生成报告失败" : result.error
                }
                isExporting = false
            }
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
