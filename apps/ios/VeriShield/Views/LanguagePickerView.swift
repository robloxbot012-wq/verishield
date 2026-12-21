import SwiftUI
import VeriShieldKit

/// 125-language 100% offline searchable picker showing native names, English names,
/// BCP-47 codes, and RTL indicators with instant live locale & layoutDirection switching.
public struct LanguagePickerView: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var searchQuery: String = ""

    public init() {}

    private var filteredLanguages: [LanguageOption] {
        appState.languageCatalog.search(query: searchQuery)
    }

    public var body: some View {
        List {
            Section {
                ForEach(filteredLanguages) { lang in
                    Button {
                        appState.activeLanguageCode = lang.code
                        HIGHaptics.notifySuccess()
                        dismiss()
                    } label: {
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(lang.nameNative)
                                    .font(.headline)
                                    .foregroundStyle(.primary)
                                HStack(spacing: 6) {
                                    Text(lang.nameEn)
                                        .font(.subheadline)
                                        .foregroundStyle(.secondary)
                                    Text("(\(lang.code))")
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.tertiary)
                                }
                            }

                            Spacer()

                            if lang.rtl {
                                Text("RTL")
                                    .font(.caption2.weight(.bold))
                                    .foregroundStyle(.orange)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 3)
                                    .background(Capsule().fill(Color.orange.opacity(0.16)))
                            }

                            if lang.code.caseInsensitiveCompare(appState.activeLanguageCode) == .orderedSame {
                                Image(systemName: "checkmark.circle.fill")
                                    .font(.title3)
                                    .foregroundStyle(HIGPalette.safe)
                            }
                        }
                        .frame(minHeight: HIGMetrics.minTapTarget)
                    }
                    .accessibilityLabel("\(lang.nameEn), \(lang.nameNative)\(lang.rtl ? ", right-to-left" : "")")
                    .accessibilityAddTraits(
                        lang.code.caseInsensitiveCompare(appState.activeLanguageCode) == .orderedSame
                            ? [.isButton, .isSelected]
                            : [.isButton]
                    )
                }
            } header: {
                Text("\(filteredLanguages.count) of \(appState.languageCatalog.languages.count) Offline Languages")
            }
        }
        .searchable(text: $searchQuery, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search language or native script")
        .navigationTitle(appState.t(.settingsLanguage))
        .navigationBarTitleDisplayMode(.inline)
    }
}
