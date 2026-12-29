package com.xihale.snirect.ui.screens

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class AppWhitelistFilteringTest {

    // Pre-sorted by label.lowercase() to match InstalledAppsCache ordering.
    private val preSortedApps = listOf(
        AppItem("com.example.alpha", "alpha", isSystem = false),
        AppItem("com.android.browser", "Android Browser", isSystem = true),
        AppItem("com.example.beta.upper", "Beta", isSystem = false),
        AppItem("com.example.beta.lower", "beta", isSystem = false),
        AppItem("com.android.chrome", "Chrome", isSystem = false),
        AppItem("com.discord", "discord", isSystem = false),
        AppItem("org.mozilla.firefox", "Firefox", isSystem = false),
        AppItem("com.android.settings", "Settings", isSystem = true),
        AppItem("com.example.zebra", "Zebra", isSystem = false),
        AppItem("us.zoom.videomeetings", "zoom", isSystem = false)
    )

    private val browsers = setOf(
        "com.android.browser",
        "com.android.chrome",
        "org.mozilla.firefox"
    )

    @Test
    fun filterBaseWhitelistApps_filtersBySystemBrowsersAndSearchQuery() {
        val userOnly = filterBaseWhitelistApps(
            allApps = preSortedApps,
            browserPackages = browsers,
            showSystemApps = false,
            browsersOnly = false,
            searchQuery = ""
        )
        assertTrue(userOnly.none { it.isSystem })
        assertEquals(8, userOnly.size)

        val userBrowsers = filterBaseWhitelistApps(
            allApps = preSortedApps,
            browserPackages = browsers,
            showSystemApps = false,
            browsersOnly = true,
            searchQuery = "   "
        )
        assertEquals(
            listOf("com.android.chrome", "org.mozilla.firefox"),
            userBrowsers.map { it.packageName }
        )

        val allBrowsers = filterBaseWhitelistApps(
            allApps = preSortedApps,
            browserPackages = browsers,
            showSystemApps = true,
            browsersOnly = true,
            searchQuery = ""
        )
        assertEquals(
            listOf("com.android.browser", "com.android.chrome", "org.mozilla.firefox"),
            allBrowsers.map { it.packageName }
        )

        val byLabelCaseInsensitive = filterBaseWhitelistApps(
            allApps = preSortedApps,
            browserPackages = browsers,
            showSystemApps = true,
            browsersOnly = false,
            searchQuery = "BETA"
        )
        assertEquals(
            listOf("com.example.beta.upper", "com.example.beta.lower"),
            byLabelCaseInsensitive.map { it.packageName }
        )

        val byPackageCaseInsensitive = filterBaseWhitelistApps(
            allApps = preSortedApps,
            browserPackages = browsers,
            showSystemApps = true,
            browsersOnly = false,
            searchQuery = "MOZILLA"
        )
        assertEquals(
            listOf("org.mozilla.firefox"),
            byPackageCaseInsensitive.map { it.packageName }
        )

        val unfiltered = filterBaseWhitelistApps(
            allApps = preSortedApps,
            browserPackages = browsers,
            showSystemApps = true,
            browsersOnly = false,
            searchQuery = ""
        )
        assertSame(preSortedApps, unfiltered)
    }

    @Test
    fun partitionSelectedFirst_matchesLegacySortedWithComparatorForPreSortedInputs() {
        val selections = listOf(
            emptySet(),
            preSortedApps.map { it.packageName }.toSet(),
            setOf("us.zoom.videomeetings", "com.example.beta.lower", "com.android.chrome"),
            setOf("com.example.alpha"),
            setOf("com.example.zebra", "com.discord", "com.example.beta.upper"),
            setOf("com.not.installed.app"),
            setOf("com.not.installed.app", "org.mozilla.firefox", "com.android.settings")
        )

        for (selected in selections) {
            val expected = preSortedApps.sortedWith(
                compareByDescending<AppItem> { selected.contains(it.packageName) }
                    .thenBy { it.label.lowercase() }
            )
            val actual = partitionSelectedFirst(preSortedApps, selected)
            assertEquals("Mismatch for selection=$selected", expected, actual)
        }
    }

    @Test
    fun partitionSelectedFirst_handlesEmptyAndSingleElementLists() {
        val empty = emptyList<AppItem>()
        assertSame(empty, partitionSelectedFirst(empty, setOf("com.android.chrome")))

        val single = listOf(preSortedApps.first())
        assertSame(single, partitionSelectedFirst(single, setOf(single.first().packageName)))
        assertSame(single, partitionSelectedFirst(single, emptySet()))
    }

    @Test
    fun applyWhitelistSelectionAndOrder_alphabeticalReturnsExactBaseInstance() {
        val result = applyWhitelistSelectionAndOrder(
            baseApps = preSortedApps,
            whitelistPackages = setOf("com.android.chrome", "us.zoom.videomeetings"),
            selectedOnly = false,
            sortBySelectedFirst = false
        )
        assertSame(preSortedApps, result)
    }

    @Test
    fun applyWhitelistSelectionAndOrder_selectedCategoryFiltersInOrderWithoutExtraSorting() {
        val selected = setOf("us.zoom.videomeetings", "com.android.chrome", "com.example.beta.lower")

        val withSortOff = applyWhitelistSelectionAndOrder(
            baseApps = preSortedApps,
            whitelistPackages = selected,
            selectedOnly = true,
            sortBySelectedFirst = false
        )
        val withSortOn = applyWhitelistSelectionAndOrder(
            baseApps = preSortedApps,
            whitelistPackages = selected,
            selectedOnly = true,
            sortBySelectedFirst = true
        )

        val expected = listOf(
            "com.example.beta.lower",
            "com.android.chrome",
            "us.zoom.videomeetings"
        )
        assertEquals(expected, withSortOff.map { it.packageName })
        assertEquals(expected, withSortOn.map { it.packageName })

        assertEquals(
            emptyList<AppItem>(),
            applyWhitelistSelectionAndOrder(
                baseApps = preSortedApps,
                whitelistPackages = emptySet(),
                selectedOnly = true,
                sortBySelectedFirst = true
            )
        )
    }

    @Test
    fun whitelistSelectionMemoKey_isNullOnlyWhenSelectionDoesNotAffectVisibleList() {
        val selection = setOf("com.android.chrome")

        assertNull(
            whitelistSelectionMemoKey(
                whitelistPackages = selection,
                selectedOnly = false,
                sortBySelectedFirst = false
            )
        )
        assertSame(
            selection,
            whitelistSelectionMemoKey(
                whitelistPackages = selection,
                selectedOnly = true,
                sortBySelectedFirst = false
            )
        )
        assertSame(
            selection,
            whitelistSelectionMemoKey(
                whitelistPackages = selection,
                selectedOnly = false,
                sortBySelectedFirst = true
            )
        )
        assertSame(
            selection,
            whitelistSelectionMemoKey(
                whitelistPackages = selection,
                selectedOnly = true,
                sortBySelectedFirst = true
            )
        )
    }

    @Test
    fun stagedMemoization_whitelistChangesNeverRerunStageOneAndSkipStageTwoInAlphabeticalMode() {
        val stageOneMemo = MemoizedStage<List<Any?>, List<AppItem>>()
        val stageTwoMemo = MemoizedStage<List<Any?>, List<AppItem>>()

        fun evaluate(
            showSystemApps: Boolean,
            browsersOnly: Boolean,
            selectedOnly: Boolean,
            sortBySelectedFirst: Boolean,
            searchQuery: String,
            whitelistPackages: Set<String>
        ): Pair<List<AppItem>, List<AppItem>> {
            val base = stageOneMemo.getOrCompute(
                listOf(preSortedApps, browsers, showSystemApps, browsersOnly, searchQuery)
            ) {
                filterBaseWhitelistApps(
                    allApps = preSortedApps,
                    browserPackages = browsers,
                    showSystemApps = showSystemApps,
                    browsersOnly = browsersOnly,
                    searchQuery = searchQuery
                )
            }
            val selectionKey = whitelistSelectionMemoKey(
                whitelistPackages = whitelistPackages,
                selectedOnly = selectedOnly,
                sortBySelectedFirst = sortBySelectedFirst
            )
            val filtered = stageTwoMemo.getOrCompute(
                listOf(base, selectedOnly, sortBySelectedFirst, selectionKey)
            ) {
                applyWhitelistSelectionAndOrder(
                    baseApps = base,
                    whitelistPackages = selectionKey.orEmpty(),
                    selectedOnly = selectedOnly,
                    sortBySelectedFirst = sortBySelectedFirst
                )
            }
            return base to filtered
        }

        // Initial composition in alphabetical mode (All tab).
        val (base1, filtered1) = evaluate(
            showSystemApps = false,
            browsersOnly = false,
            selectedOnly = false,
            sortBySelectedFirst = false,
            searchQuery = "",
            whitelistPackages = emptySet()
        )
        assertEquals(1, stageOneMemo.invocations)
        assertEquals(1, stageTwoMemo.invocations)
        assertSame(base1, filtered1)

        // Rapid checkbox toggles in alphabetical mode: neither stage re-runs.
        val (base2, filtered2) = evaluate(
            showSystemApps = false,
            browsersOnly = false,
            selectedOnly = false,
            sortBySelectedFirst = false,
            searchQuery = "",
            whitelistPackages = setOf("com.android.chrome")
        )
        val (base3, filtered3) = evaluate(
            showSystemApps = false,
            browsersOnly = false,
            selectedOnly = false,
            sortBySelectedFirst = false,
            searchQuery = "",
            whitelistPackages = setOf("com.android.chrome", "org.mozilla.firefox")
        )
        assertEquals(1, stageOneMemo.invocations)
        assertEquals(1, stageTwoMemo.invocations)
        assertSame(base1, base2)
        assertSame(base1, filtered2)
        assertSame(base1, base3)
        assertSame(base1, filtered3)

        // Switching to Selected-first mode: stage one still does not re-run; stage two re-runs on taps.
        val (_, sorted1) = evaluate(
            showSystemApps = false,
            browsersOnly = false,
            selectedOnly = false,
            sortBySelectedFirst = true,
            searchQuery = "",
            whitelistPackages = setOf("com.android.chrome", "org.mozilla.firefox")
        )
        val (_, sorted2) = evaluate(
            showSystemApps = false,
            browsersOnly = false,
            selectedOnly = false,
            sortBySelectedFirst = true,
            searchQuery = "",
            whitelistPackages = setOf("com.android.chrome", "org.mozilla.firefox", "us.zoom.videomeetings")
        )
        assertEquals(1, stageOneMemo.invocations)
        assertEquals(3, stageTwoMemo.invocations)
        assertEquals(
            listOf("com.android.chrome", "org.mozilla.firefox"),
            sorted1.take(2).map { it.packageName }
        )
        assertEquals(
            listOf("com.android.chrome", "org.mozilla.firefox", "us.zoom.videomeetings"),
            sorted2.take(3).map { it.packageName }
        )

        // Switching to Selected tab and unchecking an app: stage one still does not re-run.
        val (_, selectedTab1) = evaluate(
            showSystemApps = false,
            browsersOnly = false,
            selectedOnly = true,
            sortBySelectedFirst = true,
            searchQuery = "",
            whitelistPackages = setOf("com.android.chrome", "org.mozilla.firefox", "us.zoom.videomeetings")
        )
        val (_, selectedTab2) = evaluate(
            showSystemApps = false,
            browsersOnly = false,
            selectedOnly = true,
            sortBySelectedFirst = true,
            searchQuery = "",
            whitelistPackages = setOf("com.android.chrome", "us.zoom.videomeetings")
        )
        assertEquals(1, stageOneMemo.invocations)
        assertEquals(5, stageTwoMemo.invocations)
        assertEquals(
            listOf("com.android.chrome", "org.mozilla.firefox", "us.zoom.videomeetings"),
            selectedTab1.map { it.packageName }
        )
        assertEquals(
            listOf("com.android.chrome", "us.zoom.videomeetings"),
            selectedTab2.map { it.packageName }
        )
    }

    @Test
    fun benchmarkWhitelistToggleLatency_500Apps() {
        val allApps = buildPreSortedApps(count = 500)
        val browserSet = allApps.filterIndexed { index, _ -> index % 20 == 0 }.map { it.packageName }.toSet()
        val initialSelected = allApps.filterIndexed { index, _ -> index % 5 == 0 }.map { it.packageName }.toSet()
        val toggleTargets = allApps.map { it.packageName }

        fun legacyFilterAndSort(
            showSystemApps: Boolean,
            sortBySelectedFirst: Boolean,
            whitelistPackages: Set<String>
        ): List<AppItem> {
            val list = allApps.asSequence()
                .filter { if (!showSystemApps) !it.isSystem else true }
                .filter { true }
                .filter { true }
                .toList()
            return if (sortBySelectedFirst) {
                list.sortedWith(
                    compareByDescending<AppItem> { whitelistPackages.contains(it.packageName) }
                        .thenBy { it.label.lowercase() }
                )
            } else {
                list
            }
        }

        // Pre-compute stage-one base list once (not invalidated by checkbox taps).
        val baseFiltered = filterBaseWhitelistApps(
            allApps = allApps,
            browserPackages = browserSet,
            showSystemApps = false,
            browsersOnly = false,
            searchQuery = ""
        )

        val warmupIterations = 500
        val measuredIterations = 2_000
        val toggleStates = Array(measuredIterations) { i ->
            val pkg = toggleTargets[i % toggleTargets.size]
            if (pkg in initialSelected) initialSelected - pkg else initialSelected + pkg
        }

        // Verify parity on first toggle state before benchmarking.
        assertEquals(
            legacyFilterAndSort(
                showSystemApps = false,
                sortBySelectedFirst = false,
                whitelistPackages = toggleStates[0]
            ),
            applyWhitelistSelectionAndOrder(
                baseApps = baseFiltered,
                whitelistPackages = emptySet(),
                selectedOnly = false,
                sortBySelectedFirst = false
            )
        )
        assertEquals(
            legacyFilterAndSort(
                showSystemApps = false,
                sortBySelectedFirst = true,
                whitelistPackages = toggleStates[0]
            ),
            applyWhitelistSelectionAndOrder(
                baseApps = baseFiltered,
                whitelistPackages = toggleStates[0],
                selectedOnly = false,
                sortBySelectedFirst = true
            )
        )

        // Warmup JIT.
        var sink = 0
        for (i in 0 until warmupIterations) {
            val state = toggleStates[i % toggleStates.size]
            sink += legacyFilterAndSort(false, false, state).size
            sink += legacyFilterAndSort(false, true, state).size
            sink += applyWhitelistSelectionAndOrder(baseFiltered, state, false, true).size
        }

        // 1. Alphabetical mode toggle benchmark (500 apps).
        val legacyAlphaStart = System.nanoTime()
        for (i in 0 until measuredIterations) {
            sink += legacyFilterAndSort(false, false, toggleStates[i]).size
        }
        val legacyAlphaNs = System.nanoTime() - legacyAlphaStart

        val stageTwoAlphaMemo = MemoizedStage<List<Any?>, List<AppItem>>()
        // Initial evaluation before taps.
        stageTwoAlphaMemo.getOrCompute(listOf(baseFiltered, false, false, null)) {
            applyWhitelistSelectionAndOrder(baseFiltered, emptySet(), false, false)
        }
        val stagedAlphaStart = System.nanoTime()
        for (i in 0 until measuredIterations) {
            val selectionKey = whitelistSelectionMemoKey(
                whitelistPackages = toggleStates[i],
                selectedOnly = false,
                sortBySelectedFirst = false
            )
            val result = stageTwoAlphaMemo.getOrCompute(listOf(baseFiltered, false, false, selectionKey)) {
                applyWhitelistSelectionAndOrder(baseFiltered, selectionKey.orEmpty(), false, false)
            }
            sink += result.size
        }
        val stagedAlphaNs = System.nanoTime() - stagedAlphaStart

        // 2. Selected-first mode toggle benchmark (500 apps).
        val legacySortStart = System.nanoTime()
        for (i in 0 until measuredIterations) {
            sink += legacyFilterAndSort(false, true, toggleStates[i]).size
        }
        val legacySortNs = System.nanoTime() - legacySortStart

        val stagedSortStart = System.nanoTime()
        for (i in 0 until measuredIterations) {
            val state = toggleStates[i]
            val result = applyWhitelistSelectionAndOrder(
                baseApps = baseFiltered,
                whitelistPackages = state,
                selectedOnly = false,
                sortBySelectedFirst = true
            )
            sink += result.size
        }
        val stagedSortNs = System.nanoTime() - stagedSortStart

        val legacyAlphaUs = legacyAlphaNs / 1_000.0 / measuredIterations
        val stagedAlphaUs = stagedAlphaNs / 1_000.0 / measuredIterations
        val legacySortUs = legacySortNs / 1_000.0 / measuredIterations
        val stagedSortUs = stagedSortNs / 1_000.0 / measuredIterations

        println(
            "Whitelist 500-app toggle benchmark ($measuredIterations taps, sink=$sink): " +
                "alphabetical baseline=${"%.2f".format(
                    legacyAlphaUs
                )}us/tap vs staged=${"%.2f".format(stagedAlphaUs)}us/tap " +
                "(${"%.1f".format(legacyAlphaNs.toDouble() / stagedAlphaNs.coerceAtLeast(1L))}x); " +
                "selected-first baseline=${"%.2f".format(
                    legacySortUs
                )}us/tap vs staged=${"%.2f".format(stagedSortUs)}us/tap " +
                "(${"%.1f".format(legacySortNs.toDouble() / stagedSortNs.coerceAtLeast(1L))}x)"
        )

        assertEquals(1, stageTwoAlphaMemo.invocations)
        assertTrue(
            "Expected staged alphabetical toggle ($stagedAlphaNs ns) to beat baseline ($legacyAlphaNs ns)",
            stagedAlphaNs < legacyAlphaNs
        )
        assertTrue(
            "Expected staged selected-first toggle ($stagedSortNs ns) to beat baseline ($legacySortNs ns)",
            stagedSortNs < legacySortNs
        )
    }

    private fun buildPreSortedApps(count: Int): List<AppItem> {
        val prefixes = listOf("Alpha", "beta", "Chrome", "delta", "Echo", "firefox", "Gamma", "omega", "Signal", "zoom")
        return List(count) { i ->
            val prefix = prefixes[i % prefixes.size]
            val label = "$prefix App ${"%03d".format(i)}"
            AppItem(
                packageName = "com.example.pkg$i",
                label = label,
                isSystem = i % 5 == 0
            )
        }.sortedBy { it.label.lowercase() }
    }

    private class MemoizedStage<K, V> {
        private var hasValue = false
        private var lastKey: K? = null
        private var lastValue: V? = null
        var invocations: Int = 0
            private set

        @Suppress("UNCHECKED_CAST")
        fun getOrCompute(key: K, compute: () -> V): V {
            if (hasValue && lastKey == key) {
                return lastValue as V
            }
            invocations += 1
            val value = compute()
            lastKey = key
            lastValue = value
            hasValue = true
            return value
        }
    }
}
