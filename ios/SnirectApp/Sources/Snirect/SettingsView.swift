import SnirectCore
import SwiftUI
import UniformTypeIdentifiers

struct SettingsView: View {
    @EnvironmentObject private var vpn: VPNManager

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
    @State private var showBackupNotice = false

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

            Section { network } header: { SectionTitle("网络") }
            Section { security } header: { SectionTitle("解析与安全") }
            Section {
                certificate
            } header: {
                SectionTitle("证书")
            } footer: {
                SectionTitle("安装描述文件与开启完全信任需在系统“设置 > 通用”中手动完成。")
            }
            Section {
                backupAndReset
            } header: {
                SectionTitle("备份与重置")
            } footer: {
                SectionTitle("导出文件仅包含网络与解析偏好设置，不包含 Root CA 私钥或日志。")
            }
            Section { about } header: { SectionTitle("关于") }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle("设置")
        .sheet(isPresented: $showPort) {
            PortEditorSheet(initialPort: vpn.settings.port) { port in
                vpn.updateSettings { $0.port = port }
            }
            .presentationDetents([.medium])
        }
        .alert(updateTitle, isPresented: $showUpdate) {
            if let update, update.hasUpdate, let url = URL(string: update.releaseURL) {
                Button("前往下载") { UIApplication.shared.open(url) }
                Button("稍后", role: .cancel) {}
            } else {
                Button("好", role: .cancel) {}
            }
        } message: {
            Text(updateMessage)
        }
        .sensoryFeedback(.selection, trigger: vpn.settings)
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
                presentBackupNotice(title: "导出成功", message: "设置已保存为 JSON 备份文件。")
            case let .failure(error):
                presentBackupNotice(title: "导出失败", message: error.localizedDescription)
            }
        }
        .fileImporter(
            isPresented: $showImporter,
            allowedContentTypes: [.json]
        ) { result in
            handleImportSelection(result)
        }
        .alert("确认导入设置", isPresented: $showImportConfirm, presenting: pendingImport) { preview in
            Button("导入") {
                vpn.applyImportedSettings(preview.settings)
                pendingImport = nil
                presentBackupNotice(
                    title: "导入成功",
                    message: "已恢复：\(preview.restoredFields.joined(separator: "、"))。"
                )
            }
            Button("取消", role: .cancel) {
                pendingImport = nil
            }
        } message: { preview in
            Text(importPreviewMessage(preview))
        }
        .confirmationDialog(
            "恢复默认设置？",
            isPresented: $showResetConfirm,
            titleVisibility: .visible
        ) {
            Button("恢复默认", role: .destructive) {
                vpn.resetSettingsToDefaults()
                presentBackupNotice(title: "已恢复默认设置", message: "所有偏好设置已重置为出厂默认值，Root CA 证书保持不变。")
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("所有自定义 DNS、端口、IPv6 与日志级别都将恢复为出厂默认值，已安装的 Root CA 证书不受影响。")
        }
        .alert(backupNoticeTitle, isPresented: $showBackupNotice) {
            Button("好", role: .cancel) {}
        } message: {
            Text(backupNoticeMessage)
        }
    }

    // MARK: Sections

    @ViewBuilder private var network: some View {
        Toggle("IPv6", isOn: Binding(
            get: { vpn.settings.ipv6 },
            set: { v in vpn.updateSettings { $0.ipv6 = v } }
        ))

        Button {
            showPort = true
        } label: {
            valueRow("代理端口", vpn.settings.port == 0 ? "自动" : String(vpn.settings.port), chevron: true)
        }

        NavigationLink {
            BypassSettingsView()
        } label: {
            valueRow("绕过规则", vpn.settings.bypassSummary)
        }

        Picker("日志级别", selection: Binding(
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
            valueRow("DNS", vpn.settings.dnsSummary)
        }
        NavigationLink {
            HostnameCheckView()
        } label: {
            valueRow("主机名校验", vpn.settings.checkHostnameMode.displayName)
        }
        NavigationLink {
            DiagnosticsView()
        } label: {
            valueRow("网络诊断", "域名测试 · 导出报告")
        }
    }

    @ViewBuilder private var certificate: some View {
        Button { showCASetup = true } label: {
            HStack(spacing: 12) {
                Label(
                    "安装并信任 Root CA",
                    systemImage: vpn.caTrustStatus == .trusted ? "checkmark.seal.fill" : "exclamationmark.shield"
                )
                .foregroundStyle(Color.primary)
                Spacer(minLength: 12)
                Text(vpn.caTrustStatus.displayName)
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
                Label("复制 Root CA (PEM)", systemImage: "doc.on.doc")
                Spacer()
                if copiedPEM { Image(systemName: "checkmark").foregroundStyle(Theme.success) }
            }
        }
        Button { vpn.openSystemSettings() } label: {
            Label("打开应用权限设置", systemImage: "gear")
        }
        NavigationLink {
            CertificateHelpView()
        } label: {
            Label("证书帮助与常见问题", systemImage: "questionmark.circle")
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
                presentBackupNotice(title: "导出失败", message: error.localizedDescription)
            }
        } label: {
            Label("导出设置", systemImage: "square.and.arrow.up")
        }

        Button {
            showImporter = true
        } label: {
            Label("导入设置", systemImage: "square.and.arrow.down")
        }

        Button(role: .destructive) {
            showResetConfirm = true
        } label: {
            Label("恢复默认设置", systemImage: "arrow.counterclockwise")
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
            let preview = try vpn.previewSettingsBackup(from: data)
            pendingImport = preview
            showImportConfirm = true
        } catch {
            presentBackupNotice(title: "导入失败", message: error.localizedDescription)
        }
    }

    private func importPreviewMessage(_ preview: SettingsBackupImportPreview) -> String {
        var lines: [String] = []
        if let platform = preview.sourcePlatform {
            lines.append("来源平台：\(platform.uppercased())")
        }
        lines.append("将恢复以下设置：")
        lines.append(preview.restoredFields.joined(separator: "、"))
        return lines.joined(separator: "\n")
    }

    private func presentBackupNotice(title: String, message: String) {
        backupNoticeTitle = title
        backupNoticeMessage = message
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
                Label("检查更新", systemImage: "arrow.down.circle")
                Spacer()
                if checking { ProgressView() }
            }
        }
        LabeledContent("版本") {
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
        guard let update else { return "检查更新" }
        if isNoStableRelease { return "暂无正式版更新" }
        if !update.error.isEmpty { return "检查失败" }
        return update.hasUpdate ? "发现新版本" : "已是最新版本"
    }

    private var updateMessage: String {
        guard let update else { return "" }
        if isNoStableRelease { return "当前为测试版 \(version)，暂无正式版更新" }
        if !update.error.isEmpty { return update.error }
        return update.hasUpdate ? "最新版本：\(update.latestVersion)" : "当前版本 \(version)"
    }
}

// MARK: - TLS hostname check

struct HostnameCheckView: View {
    @EnvironmentObject private var vpn: VPNManager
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
                                Text(mode.displayName).foregroundStyle(Color.primary)
                                Text(mode.subtitle).font(.footnote).foregroundStyle(Theme.secondary)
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
        .navigationTitle("主机名校验")
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("关闭主机名校验会带来中间人风险", isPresented: $confirmOff, titleVisibility: .visible) {
            Button("仍要关闭", role: .destructive) { vpn.updateSettings { $0.checkHostnameMode = .off } }
            Button("取消", role: .cancel) {}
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

    private enum UpstreamProbeState {
        case running
        case ok(Int64)
        case failed(String)
    }

    @State private var bootstrap = ""
    @State private var bootstrapError: String?
    @State private var editorRequest: EditorRequest?
    @State private var showLastUpstreamDialog = false
    @State private var probeStates: [String: UpstreamProbeState] = [:]
    @State private var probingAll = false

    var body: some View {
        List {
            Section { presets } header: { SectionTitle("预设") }
            Section {
                ForEach(Array(vpn.settings.nameservers.enumerated()), id: \.offset) { index, server in
                    HStack(spacing: 10) {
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
                                        Text("测速中…")
                                            .font(.caption2)
                                            .foregroundStyle(Theme.secondary)
                                    case .ok(let ms):
                                        Text("\(ms) ms")
                                            .font(.caption2.monospacedDigit())
                                            .foregroundStyle(Theme.success)
                                    case .failed(let msg):
                                        Text(msg)
                                            .font(.caption2)
                                            .foregroundStyle(Theme.danger)
                                            .lineLimit(1)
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
                        Label("测试全部上游", systemImage: "speedometer")
                        Spacer()
                        if probingAll { ProgressView().controlSize(.small) }
                    }
                }
                .disabled(probingAll || vpn.settings.nameservers.isEmpty)
                Button {
                    editorRequest = EditorRequest(index: nil, initialValue: "")
                } label: { Label("添加上游", systemImage: "plus") }
            } header: {
                SectionTitle("上游 (DoH / DoT / DoQ)")
            } footer: {
                if vpn.settings.nameservers.count <= 1 {
                    Text("至少保留 1 个上游；删除最后一项时将提示恢复默认 DNS 配置。")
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
                        let validation = SettingsValidator.validateBootstrapDNSList(newValue)
                        bootstrapError = validation.errorMessage
                    }
                    .onSubmit(saveBootstrap)
            } header: {
                SectionTitle("引导 DNS（逗号分隔）")
            } footer: {
                if let bootstrapError {
                    Text(bootstrapError)
                        .foregroundStyle(Theme.danger)
                } else {
                    Text("留空将回退到默认引导 DNS（\(SnirectSettings.defaultBootstrapDNS.joined(separator: ", "))）。")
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
                title: request.index == nil ? "添加上游" : "编辑上游",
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
            "不能清空全部上游 DNS",
            isPresented: $showLastUpstreamDialog,
            titleVisibility: .visible
        ) {
            Button("恢复默认上游") {
                vpn.updateSettings { $0.nameservers = SnirectSettings.defaultNameservers }
            }
            Button("保留当前", role: .cancel) {}
        } message: {
            Text("若删除最后一个上游，连接时会自动回退到默认 DNS 配置。你可以选择恢复默认上游，或保留当前配置。")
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
                        Text(preset.name).foregroundStyle(Color.primary)
                        Text(preset.subtitle).font(.footnote).foregroundStyle(Theme.secondary)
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
        let validation = SettingsValidator.validateBootstrapDNSList(bootstrap)
        bootstrapError = validation.errorMessage
        guard validation.isValid else { return }
        vpn.updateSettings {
            $0.bootstrapDNS = validation.entries.isEmpty ? SnirectSettings.defaultBootstrapDNS : validation.entries
        }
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
                    if res.ok {
                        probeStates[server] = .ok(res.durationMs)
                    } else {
                        let msg = res.error.isEmpty ? (res.category.isEmpty ? "不可达" : res.category) : res.error
                        probeStates[server] = .failed(msg)
                    }
                } else {
                    probeStates[server] = .failed(summary.error.isEmpty ? "无响应" : summary.error)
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
                for res in summary.results {
                    if res.ok {
                        probeStates[res.upstream] = .ok(res.durationMs)
                    } else {
                        let msg = res.error.isEmpty ? (res.category.isEmpty ? "不可达" : res.category) : res.error
                        probeStates[res.upstream] = .failed(msg)
                    }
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
    @FocusState private var isFocused: Bool
    @State private var draft: String

    let onSave: (Int) -> Void

    init(initialPort: Int, onSave: @escaping (Int) -> Void) {
        _draft = State(initialValue: initialPort == 0 ? "" : String(initialPort))
        self.onSave = onSave
    }

    private var validation: PortValidationResult {
        SettingsValidator.validatePort(draft)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("0 为自动", text: $draft)
                        .keyboardType(.numberPad)
                        .monospacedDigit()
                        .focused($isFocused)
                        .submitLabel(.done)
                        .onSubmit(commit)
                } header: {
                    SectionTitle("本地代理端口")
                } footer: {
                    if let error = validation.errorMessage {
                        Text(error)
                            .foregroundStyle(Theme.danger)
                    } else {
                        Text("输入 1–65535 指定固定端口；留空或输入 0 由系统自动分配。")
                            .foregroundStyle(Theme.secondary)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(Theme.background)
            .navigationTitle("代理端口")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存", action: commit)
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
        SettingsValidator.validateDNSUpstream(draft)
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
                    SectionTitle("上游地址")
                } footer: {
                    if showInlineError, let error = validation.errorMessage {
                        Text(error)
                            .foregroundStyle(Theme.danger)
                    } else {
                        Text(SettingsValidator.dnsFormatHint)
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
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存", action: commit)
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
    @State private var editorRequest: EditorRequest?

    var body: some View {
        List {
            if vpn.hasPendingConfigChanges && vpn.isConnected {
                PendingBanner()
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
            }

            Section {
                Toggle("绕过局域网", isOn: Binding(
                    get: { vpn.settings.bypassLAN },
                    set: { v in vpn.updateSettings { $0.bypassLAN = v } }
                ))
            } header: {
                SectionTitle("本地与局域网")
            } footer: {
                Text("开启时，*.local 及私网段（10.0.0.0/8、172.16.0.0/12、192.168.0.0/16）将直连。127.0.0.1 与 localhost 始终绕过以防代理回环。")
                    .foregroundStyle(Theme.secondary)
            }

            Section {
                if vpn.settings.bypassDomains.isEmpty {
                    Text("暂无自定义规则")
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
                                    .frame(width: 34, alignment: .leading)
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
                    Label("添加规则", systemImage: "plus")
                }
            } header: {
                SectionTitle("自定义绕过规则")
            } footer: {
                Text("命中的域名或 IP/CIDR 将跳过本地代理直连，适用于证书固定或银行类应用。更改在重新连接后生效。")
                    .foregroundStyle(Theme.secondary)
            }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle("绕过规则")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if !vpn.settings.bypassDomains.isEmpty {
                EditButton()
            }
        }
        .sheet(item: $editorRequest) { request in
            BypassDomainEditorSheet(
                title: request.index == nil ? "添加绕过规则" : "编辑绕过规则",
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
        if entry.hasPrefix("*.") { return "通配" }
        if entry.contains(":") || entry.allSatisfy({ $0.isASCII && ($0.isNumber || $0 == ".") }) {
            return "IP"
        }
        return "域名"
    }
}

private struct BypassDomainEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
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
        SettingsValidator.validateBypassDomain(draft)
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
            return "该规则已存在"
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
                    SectionTitle("域名或 IP/CIDR")
                } footer: {
                    if let error = inlineErrorMessage {
                        Text(error)
                            .foregroundStyle(Theme.danger)
                    } else {
                        Text(SettingsValidator.bypassFormatHint)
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
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存", action: commit)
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
