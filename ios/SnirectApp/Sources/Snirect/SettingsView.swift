import SnirectCore
import SwiftUI

struct SettingsView: View {
    @EnvironmentObject private var vpn: VPNManager

    @State private var showPort = false
    @State private var portDraft = ""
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

            Section { network } header: { SectionTitle("网络") }
            Section { security } header: { SectionTitle("解析与安全") }
            Section {
                certificate
            } header: {
                SectionTitle("证书")
            } footer: {
                SectionTitle("安装描述文件与开启完全信任需在系统“设置 > 通用”中手动完成。")
            }
            Section { about } header: { SectionTitle("关于") }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle("设置")
        .alert("代理端口", isPresented: $showPort) {
            TextField("0 为自动", text: $portDraft).keyboardType(.numberPad)
            Button("取消", role: .cancel) {}
            Button("保存") {
                let text = portDraft.trimmingCharacters(in: .whitespaces)
                let value = text.isEmpty ? 0 : Int(text)
                if let value, (0...65535).contains(value) { vpn.updateSettings { $0.port = value } }
            }
        } message: {
            Text("1–65535；0 表示自动分配")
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
    }

    // MARK: Sections

    @ViewBuilder private var network: some View {
        Toggle("IPv6", isOn: Binding(
            get: { vpn.settings.ipv6 },
            set: { v in vpn.updateSettings { $0.ipv6 = v } }
        ))

        Button {
            portDraft = vpn.settings.port == 0 ? "" : String(vpn.settings.port)
            showPort = true
        } label: {
            valueRow("代理端口", vpn.settings.port == 0 ? "自动" : String(vpn.settings.port), chevron: true)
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
    @EnvironmentObject private var vpn: VPNManager

    @State private var bootstrap = ""
    @State private var draft = ""
    @State private var editing: Int?
    @State private var showEditor = false

    var body: some View {
        List {
            Section { presets } header: { SectionTitle("预设") }
            Section {
                ForEach(Array(vpn.settings.nameservers.enumerated()), id: \.offset) { index, server in
                    Button {
                        editing = index; draft = server; showEditor = true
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
                .onDelete { offsets in
                    vpn.updateSettings { s in
                        for i in offsets.sorted(by: >) { s.nameservers.remove(at: i) }
                    }
                }
                Button {
                    editing = nil; draft = ""; showEditor = true
                } label: { Label("添加上游", systemImage: "plus") }
            } header: { SectionTitle("上游 (DoH / DoT)") }
            Section {
                TextField("tls://223.5.5.5", text: $bootstrap)
                    .font(.footnote.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.done)
                    .onSubmit(saveBootstrap)
            } header: { SectionTitle("引导 DNS（逗号分隔）") }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle("DNS")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { EditButton() }
        .onAppear { bootstrap = vpn.settings.bootstrapDNS.joined(separator: ", ") }
        .onDisappear(perform: saveBootstrap)
        .alert(editing == nil ? "添加上游" : "编辑上游", isPresented: $showEditor) {
            TextField("https://… 或 tls://…", text: $draft)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            Button("取消", role: .cancel) {}
            Button("保存") {
                let value = draft.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !value.isEmpty else { return }
                vpn.updateSettings { s in
                    if let i = editing, i < s.nameservers.count { s.nameservers[i] = value } else { s.nameservers.append(value) }
                }
            }
        }
    }

    @ViewBuilder private var presets: some View {
        ForEach(DNSPreset.all) { preset in
            Button {
                vpn.updateSettings { $0.nameservers = preset.nameservers; $0.bootstrapDNS = preset.bootstrapDNS }
                bootstrap = preset.bootstrapDNS.joined(separator: ", ")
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

    private func saveBootstrap() {
        let list = bootstrap.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        vpn.updateSettings { $0.bootstrapDNS = list.isEmpty ? SnirectSettings.defaultBootstrapDNS : list }
    }

    private func kind(_ s: String) -> String {
        s.hasPrefix("https://") ? "DoH" : (s.hasPrefix("tls://") ? "DoT" : "UDP")
    }
}
