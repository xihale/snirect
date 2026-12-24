package com.xihale.snirect.ui.screens

import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import com.xihale.snirect.data.repository.ConfigRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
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

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun collectSessionUptimeTicks_suspendsWhenStoppedAndRefreshesImmediatelyOnStart() = runTest {
        val mainDispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(mainDispatcher)
        try {
            val owner = object : LifecycleOwner {
                lateinit var registry: LifecycleRegistry
                override val lifecycle: Lifecycle get() = registry
            }
            val registry = LifecycleRegistry.createUnsafe(owner)
            owner.registry = registry

            var nowMs = 10_000L
            var clockReads = 0
            val ticks = mutableListOf<Long>()
            val job = launch {
                collectSessionUptimeTicks(
                    lifecycle = registry,
                    sessionStartElapsedMs = 10_000L,
                    elapsedRealtimeProvider = {
                        clockReads += 1
                        nowMs
                    },
                    tickIntervalMs = 1_000L,
                    onTick = { ticks += it }
                )
            }

            // Before STARTED: zero wakeups/ticks even as time advances.
            registry.handleLifecycleEvent(Lifecycle.Event.ON_CREATE)
            advanceTimeBy(5_000L)
            runCurrent()
            assertEquals(0, clockReads)
            assertEquals(emptyList<Long>(), ticks)

            // Reaching STARTED emits immediately and then ticks once per second.
            registry.handleLifecycleEvent(Lifecycle.Event.ON_START)
            runCurrent()
            assertEquals(listOf(0L), ticks)

            nowMs = 11_000L
            advanceTimeBy(1_000L)
            runCurrent()
            assertEquals(listOf(0L, 1_000L), ticks)

            nowMs = 12_000L
            advanceTimeBy(1_000L)
            runCurrent()
            assertEquals(listOf(0L, 1_000L, 2_000L), ticks)
            val readsBeforeStop = clockReads

            // ON_STOP cancels the loop immediately: advancing time performs zero wakeups.
            registry.handleLifecycleEvent(Lifecycle.Event.ON_STOP)
            runCurrent()
            nowMs = 42_000L
            advanceTimeBy(30_000L)
            runCurrent()
            assertEquals(readsBeforeStop, clockReads)
            assertEquals(listOf(0L, 1_000L, 2_000L), ticks)

            // Returning to ON_START refreshes immediately without waiting 1000 ms.
            registry.handleLifecycleEvent(Lifecycle.Event.ON_START)
            runCurrent()
            assertEquals(listOf(0L, 1_000L, 2_000L, 32_000L), ticks)

            // Subsequent tick resumes on the 1-second cadence.
            nowMs = 43_000L
            advanceTimeBy(1_000L)
            runCurrent()
            assertEquals(listOf(0L, 1_000L, 2_000L, 32_000L, 33_000L), ticks)

            job.cancel()
        } finally {
            Dispatchers.resetMain()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun collectSessionUptimeTicks_clampsNegativeElapsedToZero() = runTest {
        val mainDispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(mainDispatcher)
        try {
            val owner = object : LifecycleOwner {
                lateinit var registry: LifecycleRegistry
                override val lifecycle: Lifecycle get() = registry
            }
            val registry = LifecycleRegistry.createUnsafe(owner)
            owner.registry = registry
            registry.handleLifecycleEvent(Lifecycle.Event.ON_CREATE)
            registry.handleLifecycleEvent(Lifecycle.Event.ON_START)

            val ticks = mutableListOf<Long>()
            val job = launch {
                collectSessionUptimeTicks(
                    lifecycle = registry,
                    sessionStartElapsedMs = 10_000L,
                    elapsedRealtimeProvider = { 9_000L },
                    tickIntervalMs = 1_000L,
                    onTick = { ticks += it }
                )
            }

            runCurrent()
            assertEquals(listOf(0L), ticks)
            job.cancel()
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun effectiveWhitelistCount_handlesEmptyDisjointAndOverlappingSetsWithoutMutation() {
        assertEquals(0, effectiveWhitelistCount(emptySet(), emptySet()))
        assertEquals(0, effectiveWhitelistCount(emptySet(), setOf("a", "b")))
        assertEquals(2, effectiveWhitelistCount(setOf("a", "b"), emptySet()))
        assertEquals(2, effectiveWhitelistCount(setOf("a", "b"), setOf("c", "d")))

        // Verify membership checks against autoExcludedPackages without constructing a difference Set.
        var containsLookups = 0
        val trackedAutoExcluded = object : AbstractSet<String>() {
            private val backing = setOf("b", "d")
            override val size: Int get() = backing.size
            override fun iterator(): Iterator<String> = backing.iterator()
            override fun contains(element: String): Boolean {
                containsLookups += 1
                return backing.contains(element)
            }
        }
        val whitelist = setOf("a", "b", "c", "d", "e")
        assertEquals(3, effectiveWhitelistCount(whitelist, trackedAutoExcluded))
        assertEquals(whitelist.size, containsLookups)
    }
}
