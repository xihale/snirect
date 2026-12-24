import SwiftUI

struct LogsView: View {
    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.locale) private var locale

    @State private var query = ""
    @State private var filter: LogLevel?
    @State private var confirmClear = false
    @State private var copyTrigger = 0
    @State private var showCopiedCheckmark = false
    @State private var copyResetTask: Task<Void, Never>?

    private var entries: [LogEntry] {
        vpn.logEntries.filter { entry in
            (filter == nil || entry.level == filter)
                && (query.isEmpty || entry.rawLine.localizedCaseInsensitiveContains(query))
        }
    }

    private var hasActiveFilters: Bool {
        filter != nil || !query.isEmpty
    }

    private var exportText: String {
        Self.exportText(entries: entries, allLogsText: vpn.logsText, hasActiveFilters: hasActiveFilters)
    }

    static func exportText(
        entries: [LogEntry],
        allLogsText: String,
        hasActiveFilters: Bool
    ) -> String {
        hasActiveFilters ? entries.map(\.rawLine).joined(separator: "\n") : allLogsText
    }

    var body: some View {
        Group {
            if entries.isEmpty {
                ContentUnavailableView {
                    Label(
                        L10n.string(vpn.logEntries.isEmpty ? "logs.empty.noLogs" : "logs.empty.noMatches", locale: locale),
                        systemImage: "text.alignleft"
                    )
                        .foregroundStyle(Color.primary)
                } description: {
                    EmptyView()
                } actions: {
                    if !vpn.logEntries.isEmpty && hasActiveFilters {
                        Button(L10n.string("logs.action.clearFilters", locale: locale)) {
                            filter = nil
                            query = ""
                        }
                        .buttonStyle(SecondaryButtonStyle())
                    }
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
        .navigationTitle(L10n.string("tab.logs", locale: locale))
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $query, prompt: L10n.string("logs.search.prompt", locale: locale))
        .refreshable { await vpn.refreshStatusAndLogs() }
        .task { await vpn.refreshStatusAndLogs() }
        .onDisappear { copyResetTask?.cancel() }
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Menu {
                    Picker(L10n.string("logs.filter.level", locale: locale), selection: $filter) {
                        Text(L10n.string("logs.filter.all", locale: locale)).tag(LogLevel?.none)
                        ForEach(LogLevel.allCases) { Text($0.displayName).tag(LogLevel?.some($0)) }
                    }
                } label: {
                    Image(systemName: filter == nil
                          ? "line.3.horizontal.decrease.circle"
                          : "line.3.horizontal.decrease.circle.fill")
                }
                .accessibilityLabel(L10n.string("logs.a11y.filterLevel", locale: locale))
            }
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    UIPasteboard.general.string = exportText
                    copyTrigger += 1
                    showCopiedCheckmark = true
                    copyResetTask?.cancel()
                    copyResetTask = Task {
                        try? await Task.sleep(for: .seconds(1.5))
                        guard !Task.isCancelled else { return }
                        showCopiedCheckmark = false
                    }
                } label: {
                    if showCopiedCheckmark {
                        Image(systemName: "checkmark")
                            .foregroundStyle(Theme.success)
                    } else {
                        Image(systemName: "doc.on.doc")
                    }
                }
                    .accessibilityLabel(L10n.string(showCopiedCheckmark ? "logs.a11y.copied" : "logs.a11y.copy", locale: locale))
                    .disabled(exportText.isEmpty)
                ShareLink(item: exportText) { Image(systemName: "square.and.arrow.up") }
                    .accessibilityLabel(L10n.string("logs.a11y.share", locale: locale))
                    .disabled(exportText.isEmpty)
                Button {
                    Task { await vpn.refreshStatusAndLogs() }
                } label: { Image(systemName: "arrow.clockwise") }
                    .accessibilityLabel(L10n.string("logs.a11y.refresh", locale: locale))
                    .disabled(vpn.isRefreshing)
                Button(role: .destructive) {
                    confirmClear = true
                } label: { Image(systemName: "trash") }
                    .accessibilityLabel(L10n.string("logs.a11y.clear", locale: locale))
                    .disabled(vpn.logEntries.isEmpty)
            }
        }
        .confirmationDialog(
            L10n.string("logs.clear.confirmTitle", locale: locale),
            isPresented: $confirmClear,
            titleVisibility: .visible
        ) {
            Button(L10n.string("logs.clear.action", locale: locale), role: .destructive) { Task { await vpn.clearLogs() } }
            Button(L10n.string("action.cancel", locale: locale), role: .cancel) {}
        }
        .sensoryFeedback(.success, trigger: copyTrigger)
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
