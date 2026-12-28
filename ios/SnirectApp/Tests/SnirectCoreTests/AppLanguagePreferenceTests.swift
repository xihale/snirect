import Foundation
@testable import SnirectCore
import XCTest

final class AppLanguagePreferenceTests: XCTestCase {
    private func makeIsolatedDefaults(prefix: String) throws -> (defaults: UserDefaults, suiteName: String) {
        let suiteName = "com.xihale.snirect.tests.\(prefix).\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        return (defaults, suiteName)
    }

    private func restore(_ value: String?, in defaults: UserDefaults) {
        if let value {
            defaults.set(value, forKey: AppLanguagePreference.storageKey)
        } else {
            defaults.removeObject(forKey: AppLanguagePreference.storageKey)
        }
    }

    func testSaveAndLoadRoundTripWithExplicitDefaults() throws {
        let (defaults, suiteName) = try makeIsolatedDefaults(prefix: "language.roundtrip")
        defer { defaults.removePersistentDomain(forName: suiteName) }

        XCTAssertEqual(AppLanguagePreference.load(from: defaults), .system)

        AppLanguagePreference.save(.simplifiedChinese, to: defaults)
        XCTAssertEqual(AppLanguagePreference.load(from: defaults), .simplifiedChinese)

        AppLanguagePreference.save(.english, to: defaults)
        XCTAssertEqual(AppLanguagePreference.load(from: defaults), .english)

        AppLanguagePreference.save(.system, to: defaults)
        XCTAssertEqual(AppLanguagePreference.load(from: defaults), .system)
    }

    func testSaveAndLoadRoundTripWithSharedAppGroupDefaults() {
        let shared = AppLanguagePreference.sharedDefaults
        let standard = UserDefaults.standard
        let previousShared = shared.string(forKey: AppLanguagePreference.storageKey)
        let previousStandard = standard.string(forKey: AppLanguagePreference.storageKey)
        defer {
            restore(previousShared, in: shared)
            restore(previousStandard, in: standard)
        }

        shared.removeObject(forKey: AppLanguagePreference.storageKey)
        standard.removeObject(forKey: AppLanguagePreference.storageKey)

        XCTAssertEqual(AppLanguagePreference.load(), .system)

        AppLanguagePreference.save(.simplifiedChinese)
        XCTAssertEqual(shared.string(forKey: AppLanguagePreference.storageKey), AppLanguage.simplifiedChinese.rawValue)
        XCTAssertEqual(AppLanguagePreference.load(), .simplifiedChinese)
        XCTAssertEqual(AppLanguagePreference.current, .simplifiedChinese)
        XCTAssertEqual(AppLanguagePreference.resolvedLocale, Locale(identifier: "zh-Hans"))

        AppLanguagePreference.save(.english)
        XCTAssertEqual(shared.string(forKey: AppLanguagePreference.storageKey), AppLanguage.english.rawValue)
        XCTAssertEqual(AppLanguagePreference.current, .english)
        XCTAssertEqual(AppLanguagePreference.resolvedLocale, Locale(identifier: "en"))
    }

    func testLoadMigratesLegacyStandardDefaultsOnce() throws {
        let (sharedStore, sharedSuite) = try makeIsolatedDefaults(prefix: "language.shared")
        let (legacyStore, legacySuite) = try makeIsolatedDefaults(prefix: "language.legacy")
        defer {
            sharedStore.removePersistentDomain(forName: sharedSuite)
            legacyStore.removePersistentDomain(forName: legacySuite)
        }

        legacyStore.set(AppLanguage.simplifiedChinese.rawValue, forKey: AppLanguagePreference.storageKey)

        let migrated = AppLanguagePreference.load(from: sharedStore, legacyDefaults: legacyStore)
        XCTAssertEqual(migrated, .simplifiedChinese)
        XCTAssertEqual(
            sharedStore.string(forKey: AppLanguagePreference.storageKey),
            AppLanguage.simplifiedChinese.rawValue
        )
        XCTAssertNil(legacyStore.string(forKey: AppLanguagePreference.storageKey))

        // Clearing sharedStore after migration should not resurrect the removed legacy value.
        sharedStore.removeObject(forKey: AppLanguagePreference.storageKey)
        XCTAssertEqual(AppLanguagePreference.load(from: sharedStore, legacyDefaults: legacyStore), .system)
    }

    func testLoadDoesNotOverwriteExistingSharedPreferenceWithLegacyValue() throws {
        let (sharedStore, sharedSuite) = try makeIsolatedDefaults(prefix: "language.shared.existing")
        let (legacyStore, legacySuite) = try makeIsolatedDefaults(prefix: "language.legacy.existing")
        defer {
            sharedStore.removePersistentDomain(forName: sharedSuite)
            legacyStore.removePersistentDomain(forName: legacySuite)
        }

        sharedStore.set(AppLanguage.english.rawValue, forKey: AppLanguagePreference.storageKey)
        legacyStore.set(AppLanguage.simplifiedChinese.rawValue, forKey: AppLanguagePreference.storageKey)

        let loaded = AppLanguagePreference.load(from: sharedStore, legacyDefaults: legacyStore)
        XCTAssertEqual(loaded, .english)
        XCTAssertEqual(sharedStore.string(forKey: AppLanguagePreference.storageKey), AppLanguage.english.rawValue)
    }

    func testLoadWithExplicitDefaultsSkipsLegacyFallback() throws {
        let (explicitDefaults, suiteName) = try makeIsolatedDefaults(prefix: "language.explicit")
        defer { explicitDefaults.removePersistentDomain(forName: suiteName) }

        let standard = UserDefaults.standard
        let previousStandard = standard.string(forKey: AppLanguagePreference.storageKey)
        defer { restore(previousStandard, in: standard) }

        standard.set(AppLanguage.simplifiedChinese.rawValue, forKey: AppLanguagePreference.storageKey)

        XCTAssertEqual(AppLanguagePreference.load(from: explicitDefaults), .system)
        XCTAssertNil(explicitDefaults.string(forKey: AppLanguagePreference.storageKey))
    }

    func testLoadWhenStoreEqualsLegacyDefaultsPreservesStoredValue() throws {
        let (store, suiteName) = try makeIsolatedDefaults(prefix: "language.same")
        defer { store.removePersistentDomain(forName: suiteName) }

        store.set(AppLanguage.english.rawValue, forKey: AppLanguagePreference.storageKey)

        XCTAssertEqual(AppLanguagePreference.load(from: store, legacyDefaults: store), .english)
        XCTAssertEqual(store.string(forKey: AppLanguagePreference.storageKey), AppLanguage.english.rawValue)
    }

    func testTunnelControlErrorResolvesLocaleFromSharedAppGroupPreference() {
        let shared = AppLanguagePreference.sharedDefaults
        let standard = UserDefaults.standard
        let previousShared = shared.string(forKey: AppLanguagePreference.storageKey)
        let previousStandard = standard.string(forKey: AppLanguagePreference.storageKey)
        defer {
            restore(previousShared, in: shared)
            restore(previousStandard, in: standard)
        }

        shared.removeObject(forKey: AppLanguagePreference.storageKey)
        standard.removeObject(forKey: AppLanguagePreference.storageKey)

        let error = TunnelControlError.caNotGenerated
        let expectedEnglish = error.localizedMessage(locale: Locale(identifier: "en"))
        let expectedChinese = error.localizedMessage(locale: Locale(identifier: "zh-Hans"))
        XCTAssertNotEqual(expectedEnglish, expectedChinese)

        AppLanguagePreference.save(.english)
        XCTAssertEqual(error.errorDescription, expectedEnglish)
        XCTAssertEqual(String(localized: error.localizedStringResource), expectedEnglish)

        AppLanguagePreference.save(.simplifiedChinese)
        XCTAssertEqual(error.errorDescription, expectedChinese)
        XCTAssertEqual(String(localized: error.localizedStringResource), expectedChinese)
    }
}
