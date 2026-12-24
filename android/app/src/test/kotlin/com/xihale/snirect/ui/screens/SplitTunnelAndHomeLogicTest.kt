package com.xihale.snirect.ui.screens

import com.xihale.snirect.data.repository.ConfigRepository
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SplitTunnelAndHomeLogicTest {

    private val appChrome = AppItem("com.android.chrome", "Chrome", isSystem = false)
    private val appFirefox = AppItem("org.mozilla.firefox", "Firefox", isSystem = false)
    private val appSystem = AppItem("com.android.settings", "Settings", isSystem = true)
    private val appSelf = AppItem("com.xihale.snirect", "Snirect", isSystem = false)

    @Test
    fun formatSessionUptime_formatsSecondsMinutesHoursAndClampsNegative() {
        assertEquals("00:00", formatSessionUptime(-5_000L))
        assertEquals("00:00", formatSessionUptime(0L))
        assertEquals("00:00", formatSessionUptime(999L))
        assertEquals("00:01", formatSessionUptime(1_000L))
        assertEquals("00:59", formatSessionUptime(59_000L))
        assertEquals("01:00", formatSessionUptime(60_000L))
        assertEquals("59:59", formatSessionUptime(3_599_000L))
        assertEquals("1:00:00", formatSessionUptime(3_600_000L))
        assertEquals("12:34:56", formatSessionUptime(((12L * 3600L) + (34L * 60L) + 56L) * 1_000L))
    }

    @Test
    fun effectiveWhitelistCount_subtractsAutoExcludedPackages() {
        assertEquals(
            1,
            effectiveWhitelistCount(
                whitelistPackages = setOf("a", "b"),
                autoExcludedPackages = setOf("b", "c")
            )
        )
        assertEquals(
            0,
            effectiveWhitelistCount(
                whitelistPackages = setOf("a"),
                autoExcludedPackages = setOf("a")
            )
        )
    }

    @Test
    fun isWhitelistGlobalFallback_trueOnlyWhenWhitelistHasZeroEffectiveApps() {
        assertTrue(
            isWhitelistGlobalFallback(
                filterMode = ConfigRepository.FILTER_MODE_WHITELIST,
                whitelistPackages = emptySet(),
                autoExcludedPackages = emptySet()
            )
        )
        assertTrue(
            isWhitelistGlobalFallback(
                filterMode = ConfigRepository.FILTER_MODE_WHITELIST,
                whitelistPackages = setOf("a"),
                autoExcludedPackages = setOf("a")
            )
        )
        assertFalse(
            isWhitelistGlobalFallback(
                filterMode = ConfigRepository.FILTER_MODE_WHITELIST,
                whitelistPackages = setOf("a", "b"),
                autoExcludedPackages = setOf("a")
            )
        )
        assertFalse(
            isWhitelistGlobalFallback(
                filterMode = ConfigRepository.FILTER_MODE_BLACKLIST,
                whitelistPackages = emptySet(),
                autoExcludedPackages = emptySet()
            )
        )
        assertFalse(
            isWhitelistGlobalFallback(
                filterMode = ConfigRepository.FILTER_MODE_NONE,
                whitelistPackages = emptySet(),
                autoExcludedPackages = emptySet()
            )
        )
    }

    @Test
    fun batchSelectionHelpers_scopeToFilteredAppsAndDetectNoOps() {
        val filtered = listOf(appChrome, appFirefox)
        val outside = "com.example.outside"

        // Empty filtered list disables both actions and leaves selection untouched.
        assertFalse(canSelectAllFiltered(setOf(outside), emptyList()))
        assertFalse(canClearFiltered(setOf(outside), emptyList()))
        assertEquals(setOf(outside), selectAllFilteredPackages(setOf(outside), emptyList()))
        assertEquals(setOf(outside), clearFilteredPackages(setOf(outside), emptyList()))

        // None of filtered selected: Select All enabled, Clear disabled.
        assertTrue(canSelectAllFiltered(setOf(outside), filtered))
        assertFalse(canClearFiltered(setOf(outside), filtered))

        // Select All adds only filtered apps and preserves outside selections.
        val afterSelectAll = selectAllFilteredPackages(setOf(outside), filtered)
        assertEquals(setOf(outside, appChrome.packageName, appFirefox.packageName), afterSelectAll)

        // All of filtered selected: Select All disabled, Clear enabled.
        assertFalse(canSelectAllFiltered(afterSelectAll, filtered))
        assertTrue(canClearFiltered(afterSelectAll, filtered))

        // Clear removes only filtered apps and preserves outside selections.
        val afterClear = clearFilteredPackages(afterSelectAll, filtered)
        assertEquals(setOf(outside), afterClear)
    }

    @Test
    fun isAutoExcludedConflict_onlyTrueWhenSelectedAndAutoExcludedInWhitelistMode() {
        assertTrue(
            isAutoExcludedConflict(
                isSelected = true,
                isAutoExcluded = true,
                filterMode = ConfigRepository.FILTER_MODE_WHITELIST
            )
        )
        assertFalse(
            isAutoExcludedConflict(
                isSelected = false,
                isAutoExcluded = true,
                filterMode = ConfigRepository.FILTER_MODE_WHITELIST
            )
        )
        assertFalse(
            isAutoExcludedConflict(
                isSelected = true,
                isAutoExcluded = false,
                filterMode = ConfigRepository.FILTER_MODE_WHITELIST
            )
        )
        assertFalse(
            isAutoExcludedConflict(
                isSelected = true,
                isAutoExcluded = true,
                filterMode = ConfigRepository.FILTER_MODE_BLACKLIST
            )
        )
        assertFalse(
            isAutoExcludedConflict(
                isSelected = true,
                isAutoExcluded = true,
                filterMode = ConfigRepository.FILTER_MODE_NONE
            )
        )
    }

    @Test
    fun filterAutoExcludePickerApps_excludesOwnPackageAlreadyExcludedAndHonorsQueryAndSystemToggle() {
        val all = listOf(appChrome, appFirefox, appSystem, appSelf)

        val defaultList = filterAutoExcludePickerApps(
            allApps = all,
            excludedPackages = setOf(appChrome.packageName),
            ownPackageName = appSelf.packageName,
            searchQuery = "",
            showSystemApps = false
        )
        assertEquals(listOf(appFirefox), defaultList)

        val withSystem = filterAutoExcludePickerApps(
            allApps = all,
            excludedPackages = setOf(appChrome.packageName),
            ownPackageName = appSelf.packageName,
            searchQuery = "",
            showSystemApps = true
        )
        assertEquals(listOf(appFirefox, appSystem), withSystem)

        val byPackageQuery = filterAutoExcludePickerApps(
            allApps = all,
            excludedPackages = emptySet(),
            ownPackageName = appSelf.packageName,
            searchQuery = "mozilla",
            showSystemApps = true
        )
        assertEquals(listOf(appFirefox), byPackageQuery)

        val byLabelQuery = filterAutoExcludePickerApps(
            allApps = all,
            excludedPackages = emptySet(),
            ownPackageName = appSelf.packageName,
            searchQuery = "SET",
            showSystemApps = true
        )
        assertEquals(listOf(appSystem), byLabelQuery)
    }
}
