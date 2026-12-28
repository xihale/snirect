import Foundation
@testable import Snirect
import SnirectCore
import XCTest

@MainActor
final class AppLanguageManagerTests: XCTestCase {
    private func makeIsolatedDefaults(prefix: String) throws -> (defaults: UserDefaults, suiteName: String) {
        let suiteName = "com.xihale.snirect.tests.\(prefix).\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        return (defaults, suiteName)
    }

    func testInitLoadsSavedLanguageWithoutTriggeringReload() throws {
        let (defaults, suiteName) = try makeIsolatedDefaults(prefix: "language.manager.init")
        defer { defaults.removePersistentDomain(forName: suiteName) }

        AppLanguagePreference.save(.simplifiedChinese, to: defaults)

        var reloadCount = 0
        let manager = AppLanguageManager(
            defaults: defaults,
            controlReloader: { reloadCount += 1 }
        )

        XCTAssertEqual(manager.language, .simplifiedChinese)
        XCTAssertEqual(manager.locale, Locale(identifier: "zh-Hans"))
        XCTAssertEqual(reloadCount, 0)
    }

    func testChangingLanguagePersistsAndReloadsControlCenter() throws {
        let (defaults, suiteName) = try makeIsolatedDefaults(prefix: "language.manager.change")
        defer { defaults.removePersistentDomain(forName: suiteName) }

        var reloadCount = 0
        let manager = AppLanguageManager(
            defaults: defaults,
            controlReloader: { reloadCount += 1 }
        )
        XCTAssertEqual(manager.language, .system)
        XCTAssertEqual(reloadCount, 0)

        manager.language = .simplifiedChinese
        XCTAssertEqual(AppLanguagePreference.load(from: defaults), .simplifiedChinese)
        XCTAssertEqual(manager.locale, Locale(identifier: "zh-Hans"))
        XCTAssertEqual(reloadCount, 1)

        manager.language = .english
        XCTAssertEqual(AppLanguagePreference.load(from: defaults), .english)
        XCTAssertEqual(manager.locale, Locale(identifier: "en"))
        XCTAssertEqual(reloadCount, 2)
    }

    func testSettingSameLanguageDoesNotReloadControlCenter() throws {
        let (defaults, suiteName) = try makeIsolatedDefaults(prefix: "language.manager.noop")
        defer { defaults.removePersistentDomain(forName: suiteName) }

        AppLanguagePreference.save(.english, to: defaults)

        var reloadCount = 0
        let manager = AppLanguageManager(
            defaults: defaults,
            controlReloader: { reloadCount += 1 }
        )

        manager.language = .english
        XCTAssertEqual(reloadCount, 0)
    }
}
