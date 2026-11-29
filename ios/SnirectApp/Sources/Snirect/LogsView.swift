import SwiftUI

struct LogsView: View {
    @EnvironmentObject private var vpn: VPNManager

    @State private var query = ""
    @State private var filter: LogLevel?
    @State private var confirmClear = false
    @State private var copied = false

    private var entries: [LogEntry] {
        vpn.logEntries.filter { entry in
            (filter == nil || entry.level == filter)
                && (query.isEmpty || entry.rawLine.localizedCaseInsensitiveContains(query))
        }
    }

    var body: some View {
        Group {
            if entries.isEmpty {
                ContentUnavailableView {
                    Label(vpn.logEntries.isEmpty ? "暂无日志" : "无匹配结果", systemImage: "text.alignleft")
                        .foregroundStyle(Color.primary)
                }
            } else {
                List(entries) { entry in
                    row(entry)
                        .listRowBackground(Theme.card)
                        .listRowSeparatorTint(Color(uiColor: .separator))
                }
                .listStyle(.plain)
                .defaultScrollAnchor(.bottom)
                .scrollContentBackground(.hidden)
            }
        }
        .background(Theme.background)
        .navigationTitle("日志")
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $query, prompt: "搜索日志")
        .refreshable { await vpn.refreshStatusAndLogs() }
        .task { await vpn.refreshStatusAndLogs() }
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Menu {
                    Picker("级别", selection: $filter) {
                        Text("全部").tag(LogLevel?.none)
                        ForEach(LogLevel.allCases) { Text($0.displayName).tag(LogLevel?.some($0)) }
                    }
                } label: {
                    Image(systemName: filter == nil
                          ? "line.3.horizontal.decrease.circle"
                          : "line.3.horizontal.decrease.circle.fill")
                }
                .accessibilityLabel("级别筛选")
            }
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    UIPasteboard.general.string = vpn.logsText
                    copied = true
                } label: { Image(systemName: "doc.on.doc") }
                    .accessibilityLabel("复制日志")
                    .disabled(vpn.logsText.isEmpty)
                ShareLink(item: vpn.logsText) { Image(systemName: "square.and.arrow.up") }
                    .accessibilityLabel("分享日志")
                    .disabled(vpn.logsText.isEmpty)
                Button {
                    Task { await vpn.refreshStatusAndLogs() }
                } label: { Image(systemName: "arrow.clockwise") }
                    .accessibilityLabel("刷新")
                    .disabled(vpn.isRefreshing)
                Button(role: .destructive) {
                    confirmClear = true
                } label: { Image(systemName: "trash") }
                    .accessibilityLabel("清除日志")
                    .disabled(vpn.logEntries.isEmpty)
            }
        }
        .confirmationDialog("清除全部日志？", isPresented: $confirmClear, titleVisibility: .visible) {
            Button("清除", role: .destructive) { Task { await vpn.clearLogs() } }
            Button("取消", role: .cancel) {}
        }
        .sensoryFeedback(.success, trigger: copied)
    }

    private func row(_ entry: LogEntry) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                Text(entry.level.displayName)
                    .font(.caption2.weight(.bold).monospaced())
                    .foregroundStyle(entry.level.tintColor)
                if !entry.timestamp.isEmpty {
                    Text(entry.timestamp)
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(Theme.secondary)
                }
            }
            Text(entry.message)
                .font(.footnote.monospaced())
                .foregroundStyle(Color.primary)
                .textSelection(.enabled)
        }
        .padding(.vertical, 2)
    }
}
