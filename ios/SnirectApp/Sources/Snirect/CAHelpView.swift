import SnirectCore
import SwiftUI

struct CATroubleshootingFAQItem: Identifiable, Equatable {
    let id: String
    let questionKey: String
    let answerKey: String

    var question: String {
        question(locale: AppLanguagePreference.resolvedLocale)
    }

    var answer: String {
        answer(locale: AppLanguagePreference.resolvedLocale)
    }

    func question(locale: Locale) -> String {
        L10n.string(questionKey, locale: locale)
    }

    func answer(locale: Locale) -> String {
        L10n.string(answerKey, locale: locale)
    }

    static let all: [CATroubleshootingFAQItem] = [
        CATroubleshootingFAQItem(
            id: "why-root-ca",
            questionKey: "caHelp.faq.whyRootCA.question",
            answerKey: "caHelp.faq.whyRootCA.answer"
        ),
        CATroubleshootingFAQItem(
            id: "profile-not-in-settings",
            questionKey: "caHelp.faq.profileNotFound.question",
            answerKey: "caHelp.faq.profileNotFound.answer"
        ),
        CATroubleshootingFAQItem(
            id: "https-fails-without-full-trust",
            questionKey: "caHelp.faq.httpsFails.question",
            answerKey: "caHelp.faq.httpsFails.answer"
        ),
        CATroubleshootingFAQItem(
            id: "certificate-pinned-apps",
            questionKey: "caHelp.faq.pinnedApps.question",
            answerKey: "caHelp.faq.pinnedApps.answer"
        ),
    ]
}

struct CATroubleshootingFAQSection: View {
    @Environment(\.locale) private var locale
    @State private var expandedIDs: Set<String> = []

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L10n.string("caHelp.faq.title", locale: locale))
                .font(.footnote.weight(.semibold))
                .foregroundStyle(Theme.secondary)
                .padding(.horizontal, 4)

            VStack(spacing: 0) {
                ForEach(Array(CATroubleshootingFAQItem.all.enumerated()), id: \.element.id) { index, item in
                    let isExpanded = expandedIDs.contains(item.id)

                    VStack(alignment: .leading, spacing: 0) {
                        Button {
                            withAnimation(.easeInOut(duration: 0.2)) {
                                if isExpanded {
                                    expandedIDs.remove(item.id)
                                } else {
                                    expandedIDs.insert(item.id)
                                }
                            }
                        } label: {
                            HStack(alignment: .center, spacing: 12) {
                                Text(item.question(locale: locale))
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(Color.primary)
                                    .multilineTextAlignment(.leading)
                                    .frame(maxWidth: .infinity, alignment: .leading)

                                Image(systemName: "chevron.right")
                                    .font(.footnote.weight(.semibold))
                                    .foregroundStyle(Theme.secondary)
                                    .rotationEffect(.degrees(isExpanded ? 90 : 0))
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 14)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(isExpanded ? .isSelected : [])

                        if isExpanded {
                            Text(item.answer(locale: locale))
                                .font(.footnote)
                                .foregroundStyle(Theme.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                                .padding(.horizontal, 16)
                                .padding(.bottom, 14)
                                .transition(.opacity)
                        }
                    }

                    if index < CATroubleshootingFAQItem.all.count - 1 {
                        Divider().padding(.leading, 16)
                    }
                }
            }
            .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                    .strokeBorder(Color(uiColor: .separator).opacity(0.5), lineWidth: 0.5)
            )
        }
    }
}

struct CertificateHelpView: View {
    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.locale) private var locale
    @State private var showCASetup = false

    private var statusColor: Color {
        switch vpn.caTrustStatus {
        case .trusted: return Theme.success
        case .untrusted, .notGenerated: return Theme.warning
        case .unknown: return Theme.secondary
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                statusCard
                CATroubleshootingFAQSection()
            }
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, 28)
        }
        .background(Theme.background)
        .navigationTitle(L10n.string("caHelp.title", locale: locale))
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $showCASetup) {
            CASetupSheet()
        }
        .onAppear {
            if vpn.caTrustStatus == .unknown {
                Task { await vpn.refreshCATrustStatus() }
            }
        }
    }

    private var statusCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Image(systemName: vpn.caTrustStatus == .trusted ? "checkmark.seal.fill" : "exclamationmark.shield.fill")
                    .font(.title3)
                    .foregroundStyle(statusColor)

                VStack(alignment: .leading, spacing: 2) {
                    Text(L10n.format("caHelp.status.title", locale: locale, vpn.caTrustStatus.displayName(locale: locale)))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color.primary)
                    Text(L10n.string(
                        vpn.caTrustStatus == .trusted ? "caHelp.status.trusted" : "caHelp.status.needsSetup",
                        locale: locale
                    ))
                        .font(.footnote)
                        .foregroundStyle(Theme.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            HStack(spacing: 10) {
                Button(L10n.string("caHelp.action.setupWizard", locale: locale)) {
                    showCASetup = true
                }
                .buttonStyle(SecondaryButtonStyle())

                Button {
                    Task { await vpn.refreshCATrustStatus() }
                } label: {
                    HStack(spacing: 6) {
                        if vpn.isCheckingCATrust {
                            ProgressView()
                                .controlSize(.mini)
                        }
                        Text(L10n.string(
                            vpn.isCheckingCATrust ? "caSetup.bottom.checking" : "caSetup.bottom.recheck",
                            locale: locale
                        ))
                    }
                }
                .buttonStyle(SecondaryButtonStyle())
                .disabled(vpn.isCheckingCATrust)
            }
        }
        .padding(16)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                .strokeBorder(Color(uiColor: .separator).opacity(0.5), lineWidth: 0.5)
        )
    }
}
