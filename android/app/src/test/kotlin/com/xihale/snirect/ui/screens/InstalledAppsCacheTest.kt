package com.xihale.snirect.ui.screens

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyInt
import org.mockito.ArgumentMatchers.anyString
import org.mockito.ArgumentMatchers.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class InstalledAppsCacheTest {

    private lateinit var context: Context
    private lateinit var packageManager: PackageManager

    @Before
    fun setUp() {
        InstalledAppsCache.invalidate()
        context = mock(Context::class.java)
        packageManager = mock(PackageManager::class.java)
        `when`(context.packageManager).thenReturn(packageManager)
    }

    @After
    fun tearDown() {
        InstalledAppsCache.invalidate()
    }

    @Test
    fun load_queriesWithFlagZero_andDoesNotDecodeIconsEagerly() = runTest {
        val appA = appInfo("com.example.alpha", system = false)
        val appB = appInfo("com.example.beta", system = true)

        `when`(
            packageManager.queryIntentActivities(
                any(Intent::class.java),
                any(PackageManager.ResolveInfoFlags::class.java)
            )
        ).thenReturn(emptyList())
        `when`(packageManager.getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java)))
            .thenReturn(listOf(appB, appA))
        `when`(packageManager.getApplicationLabel(appA)).thenReturn("Alpha")
        `when`(packageManager.getApplicationLabel(appB)).thenReturn("Beta")

        val snapshot = InstalledAppsCache.load(context)

        val resolveFlagsCaptor = ArgumentCaptor.forClass(PackageManager.ResolveInfoFlags::class.java)
        verify(packageManager).queryIntentActivities(any(Intent::class.java), resolveFlagsCaptor.capture())
        assertEquals(PackageManager.MATCH_ALL.toLong(), resolveFlagsCaptor.value.value)

        val flagsCaptor = ArgumentCaptor.forClass(PackageManager.ApplicationInfoFlags::class.java)
        verify(packageManager).getInstalledApplications(flagsCaptor.capture())
        assertEquals(0L, flagsCaptor.value.value)

        verify(packageManager, never()).getApplicationIcon(any(ApplicationInfo::class.java))
        verify(packageManager, never()).getApplicationIcon(anyString())

        assertEquals(listOf("com.example.alpha", "com.example.beta"), snapshot.apps.map { it.packageName })
        assertEquals(listOf("Alpha", "Beta"), snapshot.apps.map { it.label })
        assertEquals(listOf(false, true), snapshot.apps.map { it.isSystem })
    }

    @Test
    @Config(sdk = [30])
    fun load_preApi33_queriesWithIntFlagZero() = runTest {
        val appA = appInfo("com.example.alpha", system = false)

        @Suppress("DEPRECATION")
        `when`(packageManager.queryIntentActivities(any(Intent::class.java), eq(PackageManager.MATCH_ALL)))
            .thenReturn(emptyList())
        @Suppress("DEPRECATION")
        `when`(packageManager.getInstalledApplications(0)).thenReturn(listOf(appA))
        `when`(packageManager.getApplicationLabel(appA)).thenReturn("Alpha")

        val snapshot = InstalledAppsCache.load(context)

        @Suppress("DEPRECATION")
        verify(packageManager).queryIntentActivities(any(Intent::class.java), eq(PackageManager.MATCH_ALL))
        @Suppress("DEPRECATION")
        verify(packageManager).getInstalledApplications(0)
        verify(packageManager, never()).getApplicationIcon(any(ApplicationInfo::class.java))
        verify(packageManager, never()).getApplicationIcon(anyString())
        assertEquals(1, snapshot.apps.size)
    }

    @Test
    fun loadIcon_cachesDecodedBitmap_andEvictsOldestBeyondLruLimit() = runTest {
        `when`(packageManager.getApplicationIcon(anyString())).thenAnswer {
            ColorDrawable(Color.BLUE)
        }

        val firstPkg = "com.example.app0"
        val firstIcon = InstalledAppsCache.loadIcon(context, firstPkg)
        assertNotNull(firstIcon)
        assertSame(firstIcon, InstalledAppsCache.peekIcon(firstPkg))

        // Second call hits LruCache without calling PackageManager again.
        val cachedIcon = InstalledAppsCache.loadIcon(context, firstPkg)
        assertSame(firstIcon, cachedIcon)
        verify(packageManager, times(1)).getApplicationIcon(firstPkg)

        // Fill cache beyond ICON_CACHE_MAX_ENTRIES (64) to trigger LRU eviction of firstPkg.
        for (i in 1..InstalledAppsCache.ICON_CACHE_MAX_ENTRIES) {
            val loaded = InstalledAppsCache.loadIcon(context, "com.example.app$i")
            assertNotNull(loaded)
        }

        assertNull("Oldest icon should have been evicted from 64-entry LruCache", InstalledAppsCache.peekIcon(firstPkg))
        assertNotNull(
            "Most recently loaded icon should remain cached",
            InstalledAppsCache.peekIcon("com.example.app${InstalledAppsCache.ICON_CACHE_MAX_ENTRIES}")
        )

        // invalidate() evicts all cached icons.
        InstalledAppsCache.invalidate()
        assertNull(InstalledAppsCache.peekIcon("com.example.app${InstalledAppsCache.ICON_CACHE_MAX_ENTRIES}"))
    }

    @Test
    fun loadIcon_returnsNullOnNameNotFoundException() = runTest {
        `when`(packageManager.getApplicationIcon("com.example.uninstalled"))
            .thenThrow(PackageManager.NameNotFoundException("not installed"))

        val icon = InstalledAppsCache.loadIcon(context, "com.example.uninstalled")

        assertNull(icon)
        assertNull(InstalledAppsCache.peekIcon("com.example.uninstalled"))
    }

    @Test
    fun resolvePackages_shortCircuitsWhenEmpty() = runTest {
        val result = InstalledAppsCache.resolvePackages(context, emptySet())

        assertTrue(result.isEmpty())
        verifyNoInteractions(packageManager)
    }

    @Test
    fun resolvePackages_coldCache_queriesOnlyRequestedPackagesWithFlagZero_andHandlesUninstalled() = runTest {
        val installed = appInfo("com.example.installed", system = false)
        `when`(
            packageManager.getApplicationInfo(
                eq("com.example.installed"),
                any(PackageManager.ApplicationInfoFlags::class.java)
            )
        ).thenReturn(installed)
        `when`(
            packageManager.getApplicationInfo(
                eq("com.example.missing"),
                any(PackageManager.ApplicationInfoFlags::class.java)
            )
        ).thenThrow(PackageManager.NameNotFoundException("missing"))
        `when`(packageManager.getApplicationLabel(installed)).thenReturn("Installed App")

        val result = InstalledAppsCache.resolvePackages(
            context,
            setOf("com.example.installed", "com.example.missing")
        )

        val flagsCaptor = ArgumentCaptor.forClass(PackageManager.ApplicationInfoFlags::class.java)
        verify(packageManager).getApplicationInfo(eq("com.example.installed"), flagsCaptor.capture())
        assertEquals(0L, flagsCaptor.value.value)

        verify(packageManager, never()).getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java))
        @Suppress("DEPRECATION")
        verify(packageManager, never()).getInstalledApplications(anyInt())
        verify(packageManager, never()).getApplicationIcon(anyString())

        assertEquals(1, result.size)
        assertEquals("Installed App", result["com.example.installed"]?.label)
        assertNull(result["com.example.missing"])
    }

    @Test
    fun resolvePackages_warmCache_reusesSnapshotWithoutPackageManagerCalls() = runTest {
        val appA = appInfo("com.example.alpha", system = false)
        val appB = appInfo("com.example.beta", system = true)

        `when`(
            packageManager.queryIntentActivities(
                any(Intent::class.java),
                any(PackageManager.ResolveInfoFlags::class.java)
            )
        ).thenReturn(emptyList())
        `when`(packageManager.getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java)))
            .thenReturn(listOf(appA, appB))
        `when`(packageManager.getApplicationLabel(appA)).thenReturn("Alpha")
        `when`(packageManager.getApplicationLabel(appB)).thenReturn("Beta")

        InstalledAppsCache.load(context)

        val resolved = InstalledAppsCache.resolvePackages(
            context,
            setOf("com.example.beta", "com.example.uninstalled")
        )

        verify(packageManager, never()).getApplicationInfo(
            anyString(),
            any(PackageManager.ApplicationInfoFlags::class.java)
        )
        assertEquals(1, resolved.size)
        assertEquals("Beta", resolved["com.example.beta"]?.label)
        assertNull(resolved["com.example.uninstalled"])
    }

    @Test
    fun load_excludeSystemApps_skipsSystemLabelsAndMarksPartialSnapshot() = runTest {
        val userApp = appInfo("com.example.user", system = false)
        val systemApp = appInfo("com.android.system", system = true)

        `when`(
            packageManager.queryIntentActivities(
                any(Intent::class.java),
                any(PackageManager.ResolveInfoFlags::class.java)
            )
        ).thenReturn(emptyList())
        `when`(packageManager.getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java)))
            .thenReturn(listOf(systemApp, userApp))
        `when`(packageManager.getApplicationLabel(userApp)).thenReturn("User App")
        `when`(packageManager.getApplicationLabel(systemApp)).thenReturn("System App")

        val snapshot = InstalledAppsCache.load(context, includeSystemApps = false)

        assertFalse(snapshot.includesSystemApps)
        assertEquals(listOf("com.example.user"), snapshot.apps.map { it.packageName })
        assertEquals(listOf("User App"), snapshot.apps.map { it.label })
        verify(packageManager, times(1)).getApplicationLabel(userApp)
        verify(packageManager, never()).getApplicationLabel(systemApp)

        // Calling user-only load again hits the warm partial cache without extra PackageManager calls.
        val cachedAgain = InstalledAppsCache.load(context, includeSystemApps = false)
        assertSame(snapshot, cachedAgain)
        verify(packageManager, times(1))
            .getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java))
        verify(packageManager, never()).getApplicationLabel(systemApp)
    }

    @Test
    fun load_upgradeFromUserOnlyCache_resolvesRetainedSystemAppsWithoutRequeryingInstalledApps() = runTest {
        val userApp = appInfo("com.example.zeta", system = false)
        val systemApp = appInfo("com.android.alpha", system = true)

        `when`(
            packageManager.queryIntentActivities(
                any(Intent::class.java),
                any(PackageManager.ResolveInfoFlags::class.java)
            )
        ).thenReturn(emptyList())
        `when`(packageManager.getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java)))
            .thenReturn(listOf(userApp, systemApp))
        `when`(packageManager.getApplicationLabel(userApp)).thenReturn("Zeta")
        `when`(packageManager.getApplicationLabel(systemApp)).thenReturn("Alpha")

        val partial = InstalledAppsCache.load(context, includeSystemApps = false)
        assertFalse(partial.includesSystemApps)
        assertEquals(listOf("com.example.zeta"), partial.apps.map { it.packageName })

        val full = InstalledAppsCache.load(context, includeSystemApps = true)
        assertTrue(full.includesSystemApps)
        assertEquals(listOf("com.android.alpha", "com.example.zeta"), full.apps.map { it.packageName })
        assertEquals(listOf("Alpha", "Zeta"), full.apps.map { it.label })
        assertEquals(listOf(true, false), full.apps.map { it.isSystem })

        verify(packageManager, times(1))
            .getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java))
        verify(packageManager, times(1))
            .queryIntentActivities(any(Intent::class.java), any(PackageManager.ResolveInfoFlags::class.java))
        verify(packageManager, times(1)).getApplicationLabel(userApp)
        verify(packageManager, times(1)).getApplicationLabel(systemApp)

        // Subsequent user-only or full loads return the upgraded snapshot immediately.
        assertSame(full, InstalledAppsCache.load(context, includeSystemApps = false))
        assertSame(full, InstalledAppsCache.load(context, includeSystemApps = true))
    }

    @Test
    fun load_cancellationDuringSystemUpgrade_preservesPartialCacheForRetry() = runTest {
        val userApp = appInfo("com.example.user", system = false)
        val sysApp1 = appInfo("com.android.sys1", system = true)
        val sysApp2 = appInfo("com.android.sys2", system = true)

        `when`(
            packageManager.queryIntentActivities(
                any(Intent::class.java),
                any(PackageManager.ResolveInfoFlags::class.java)
            )
        ).thenReturn(emptyList())
        `when`(packageManager.getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java)))
            .thenReturn(listOf(userApp, sysApp1, sysApp2))
        `when`(packageManager.getApplicationLabel(userApp)).thenReturn("User")

        val partial = InstalledAppsCache.load(context, includeSystemApps = false)
        assertFalse(partial.includesSystemApps)

        val enteredSystemLabel = CountDownLatch(1)
        val allowReturn = CountDownLatch(1)
        `when`(packageManager.getApplicationLabel(sysApp1)).thenAnswer {
            enteredSystemLabel.countDown()
            allowReturn.await(5, TimeUnit.SECONDS)
            "System 1"
        }
        `when`(packageManager.getApplicationLabel(sysApp2)).thenReturn("System 2")

        val upgradeJob = launch(Dispatchers.Default) {
            InstalledAppsCache.load(context, includeSystemApps = true)
        }
        assertTrue("Upgrade did not reach system label resolution", enteredSystemLabel.await(5, TimeUnit.SECONDS))
        upgradeJob.cancel()
        allowReturn.countDown()
        upgradeJob.join()

        val afterCancel = InstalledAppsCache.peek()
        assertNotNull(afterCancel)
        assertFalse(afterCancel!!.includesSystemApps)
        assertEquals(listOf("com.example.user"), afterCancel.apps.map { it.packageName })
        verify(packageManager, never()).getApplicationLabel(sysApp2)

        // Retry succeeds without re-querying getInstalledApplications.
        `when`(packageManager.getApplicationLabel(sysApp1)).thenReturn("System 1")
        val retried = InstalledAppsCache.load(context, includeSystemApps = true)
        assertTrue(retried.includesSystemApps)
        assertEquals(
            listOf("com.android.sys1", "com.android.sys2", "com.example.user"),
            retried.apps.map { it.packageName }
        )
        verify(packageManager, times(1))
            .getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java))
    }

    @Test
    fun resolvePackages_partialUserOnlyCache_reusesUserHitsAndResolvesSystemPackages() = runTest {
        val userApp = appInfo("com.example.user", system = false)
        val systemApp = appInfo("com.android.system", system = true)

        `when`(
            packageManager.queryIntentActivities(
                any(Intent::class.java),
                any(PackageManager.ResolveInfoFlags::class.java)
            )
        ).thenReturn(emptyList())
        `when`(packageManager.getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java)))
            .thenReturn(listOf(userApp, systemApp))
        `when`(packageManager.getApplicationLabel(userApp)).thenReturn("User App")
        `when`(
            packageManager.getApplicationInfo(
                eq("com.android.system"),
                any(PackageManager.ApplicationInfoFlags::class.java)
            )
        ).thenReturn(systemApp)
        `when`(
            packageManager.getApplicationInfo(
                eq("com.example.missing"),
                any(PackageManager.ApplicationInfoFlags::class.java)
            )
        ).thenThrow(PackageManager.NameNotFoundException("missing"))
        `when`(packageManager.getApplicationLabel(systemApp)).thenReturn("System App")

        InstalledAppsCache.load(context, includeSystemApps = false)

        val resolved = InstalledAppsCache.resolvePackages(
            context,
            setOf("com.example.user", "com.android.system", "com.example.missing")
        )

        verify(packageManager, never()).getApplicationInfo(
            eq("com.example.user"),
            any(PackageManager.ApplicationInfoFlags::class.java)
        )
        verify(packageManager, times(1)).getApplicationInfo(
            eq("com.android.system"),
            any(PackageManager.ApplicationInfoFlags::class.java)
        )
        assertEquals(2, resolved.size)
        assertEquals("User App", resolved["com.example.user"]?.label)
        assertEquals("System App", resolved["com.android.system"]?.label)
        assertTrue(resolved["com.android.system"]!!.isSystem)
        assertNull(resolved["com.example.missing"])
    }

    @Test
    fun invalidate_clearsRetainedSystemApps() = runTest {
        val userApp = appInfo("com.example.user", system = false)
        val systemApp = appInfo("com.android.system", system = true)

        `when`(
            packageManager.queryIntentActivities(
                any(Intent::class.java),
                any(PackageManager.ResolveInfoFlags::class.java)
            )
        ).thenReturn(emptyList())
        `when`(packageManager.getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java)))
            .thenReturn(listOf(userApp, systemApp))
        `when`(packageManager.getApplicationLabel(userApp)).thenReturn("User App")
        `when`(packageManager.getApplicationLabel(systemApp)).thenReturn("System App")

        InstalledAppsCache.load(context, includeSystemApps = false)
        InstalledAppsCache.invalidate()

        val full = InstalledAppsCache.load(context, includeSystemApps = true)
        assertTrue(full.includesSystemApps)
        assertEquals(2, full.apps.size)
        verify(packageManager, times(2))
            .getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java))
    }

    @Test
    fun load_largeFixture_userOnlyResolvesOnlyUserLabels() = runTest {
        val userApps = (1..25).map { i -> appInfo("com.example.user$i", system = false) }
        val systemApps = (1..250).map { i -> appInfo("com.android.sys$i", system = true) }
        val allInfos = systemApps + userApps

        val labelCalls = AtomicInteger(0)
        `when`(
            packageManager.queryIntentActivities(
                any(Intent::class.java),
                any(PackageManager.ResolveInfoFlags::class.java)
            )
        ).thenReturn(emptyList())
        `when`(packageManager.getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java)))
            .thenReturn(allInfos)
        `when`(packageManager.getApplicationLabel(any(ApplicationInfo::class.java))).thenAnswer { invocation ->
            labelCalls.incrementAndGet()
            val info = invocation.getArgument<ApplicationInfo>(0)
            info.packageName
        }

        val partial = InstalledAppsCache.load(context, includeSystemApps = false)
        assertFalse(partial.includesSystemApps)
        assertEquals(25, partial.apps.size)
        assertEquals(25, labelCalls.get())

        val full = InstalledAppsCache.load(context, includeSystemApps = true)
        assertTrue(full.includesSystemApps)
        assertEquals(275, full.apps.size)
        assertEquals(275, labelCalls.get())
    }

    @Test
    fun load_largeFixture250Apps_resolvesLabelsInParallelWithBoundedConcurrency() = runTest {
        val totalApps = 250
        val perCallDelayMs = 4L
        val infos = (1..totalApps).map { i ->
            appInfo("com.example.app%03d".format(i), system = i > 50)
        }

        val activeWorkers = AtomicInteger(0)
        val maxConcurrency = AtomicInteger(0)
        val labelCalls = AtomicInteger(0)

        `when`(
            packageManager.queryIntentActivities(
                any(Intent::class.java),
                any(PackageManager.ResolveInfoFlags::class.java)
            )
        ).thenReturn(emptyList())
        `when`(packageManager.getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java)))
            .thenReturn(infos)
        `when`(packageManager.getApplicationLabel(any(ApplicationInfo::class.java))).thenAnswer { invocation ->
            val current = activeWorkers.incrementAndGet()
            maxConcurrency.accumulateAndGet(current, ::maxOf)
            try {
                Thread.sleep(perCallDelayMs)
                labelCalls.incrementAndGet()
                val info = invocation.getArgument<ApplicationInfo>(0)
                val suffix = info.packageName.substringAfterLast('.')
                if (suffix.endsWith("0")) suffix.uppercase() else suffix
            } finally {
                activeWorkers.decrementAndGet()
            }
        }

        val startNanos = System.nanoTime()
        val snapshot = InstalledAppsCache.load(context, includeSystemApps = true)
        val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos)

        assertEquals(totalApps, snapshot.apps.size)
        assertEquals(totalApps, labelCalls.get())
        assertTrue(
            "Expected parallel label resolution (maxConcurrency=${maxConcurrency.get()})",
            maxConcurrency.get() >= 2
        )
        assertTrue(
            "Expected bounded concurrency <= ${InstalledAppsCache.LABEL_RESOLVE_CONCURRENCY} " +
                "(was ${maxConcurrency.get()})",
            maxConcurrency.get() <= InstalledAppsCache.LABEL_RESOLVE_CONCURRENCY
        )
        val sequentialFloorMs = totalApps * perCallDelayMs
        assertTrue(
            "Expected parallel load (${elapsedMs}ms) to be significantly faster than sequential (${sequentialFloorMs}ms)",
            elapsedMs < (sequentialFloorMs * 3) / 4
        )
        val expectedOrder = snapshot.apps.sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.label })
        assertEquals(expectedOrder.map { it.packageName }, snapshot.apps.map { it.packageName })
    }

    @Test
    fun load_warmReadDoesNotBlockDuringInFlightSystemUpgrade() = runTest {
        val userApp = appInfo("com.example.user", system = false)
        val systemApp = appInfo("com.android.system", system = true)

        `when`(
            packageManager.queryIntentActivities(
                any(Intent::class.java),
                any(PackageManager.ResolveInfoFlags::class.java)
            )
        ).thenReturn(emptyList())
        `when`(packageManager.getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java)))
            .thenReturn(listOf(userApp, systemApp))
        `when`(packageManager.getApplicationLabel(userApp)).thenReturn("User App")

        val partial = InstalledAppsCache.load(context, includeSystemApps = false)
        assertFalse(partial.includesSystemApps)

        val enteredSystemLabel = CountDownLatch(1)
        val allowUpgradeFinish = CountDownLatch(1)
        `when`(packageManager.getApplicationLabel(systemApp)).thenAnswer {
            enteredSystemLabel.countDown()
            allowUpgradeFinish.await(5, TimeUnit.SECONDS)
            "System App"
        }

        val upgradeJob = launch(Dispatchers.Default) {
            InstalledAppsCache.load(context, includeSystemApps = true)
        }
        assertTrue("Upgrade did not reach system label resolution", enteredSystemLabel.await(5, TimeUnit.SECONDS))

        // Warm user-only read must return immediately without blocking on the in-flight upgrade.
        val warmRead = withContext(Dispatchers.Default) {
            withTimeout(2_000) {
                InstalledAppsCache.load(context, includeSystemApps = false)
            }
        }
        assertSame(partial, warmRead)

        allowUpgradeFinish.countDown()
        upgradeJob.join()

        val upgraded = InstalledAppsCache.peek()
        assertNotNull(upgraded)
        assertTrue(upgraded!!.includesSystemApps)
        assertEquals(2, upgraded.apps.size)
    }

    @Test
    fun resolvePackages_cachesResolvedEntries_doesNotCacheMisses_andClearsOnInvalidate() = runTest {
        val installed = appInfo("com.example.installed", system = false)
        val newlyInstalled = appInfo("com.example.newly", system = false)

        `when`(
            packageManager.getApplicationInfo(
                eq("com.example.installed"),
                any(PackageManager.ApplicationInfoFlags::class.java)
            )
        ).thenReturn(installed)
        `when`(
            packageManager.getApplicationInfo(
                eq("com.example.newly"),
                any(PackageManager.ApplicationInfoFlags::class.java)
            )
        ).thenThrow(PackageManager.NameNotFoundException("not installed yet"))
        `when`(packageManager.getApplicationLabel(installed)).thenReturn("Installed")

        val first = InstalledAppsCache.resolvePackages(
            context,
            setOf("com.example.installed", "com.example.newly")
        )
        assertEquals(1, first.size)
        assertEquals("Installed", first["com.example.installed"]?.label)
        assertNull(first["com.example.newly"])

        // Simulate com.example.newly getting installed later.
        `when`(
            packageManager.getApplicationInfo(
                eq("com.example.newly"),
                any(PackageManager.ApplicationInfoFlags::class.java)
            )
        ).thenReturn(newlyInstalled)
        `when`(packageManager.getApplicationLabel(newlyInstalled)).thenReturn("Newly Installed")

        // Second call reuses cached "com.example.installed" and resolves "com.example.newly".
        val second = InstalledAppsCache.resolvePackages(
            context,
            setOf("com.example.installed", "com.example.newly")
        )
        assertEquals(2, second.size)
        assertEquals("Installed", second["com.example.installed"]?.label)
        assertEquals("Newly Installed", second["com.example.newly"]?.label)
        verify(packageManager, times(1)).getApplicationInfo(
            eq("com.example.installed"),
            any(PackageManager.ApplicationInfoFlags::class.java)
        )
        verify(packageManager, times(2)).getApplicationInfo(
            eq("com.example.newly"),
            any(PackageManager.ApplicationInfoFlags::class.java)
        )

        // invalidate() clears the per-package cache.
        InstalledAppsCache.invalidate()
        val afterInvalidate = InstalledAppsCache.resolvePackages(context, setOf("com.example.installed"))
        assertEquals("Installed", afterInvalidate["com.example.installed"]?.label)
        verify(packageManager, times(2)).getApplicationInfo(
            eq("com.example.installed"),
            any(PackageManager.ApplicationInfoFlags::class.java)
        )
    }

    @Test
    fun resolvePackages_manyUncachedPackages_resolvesInParallelAndCachesHits() = runTest {
        val packages = (1..16).map { "com.example.pkg$it" }.toSet()
        val activeWorkers = AtomicInteger(0)
        val maxConcurrency = AtomicInteger(0)

        `when`(
            packageManager.getApplicationInfo(
                anyString(),
                any(PackageManager.ApplicationInfoFlags::class.java)
            )
        ).thenAnswer { invocation ->
            val pkg = invocation.getArgument<String>(0)
            appInfo(pkg, system = false)
        }
        `when`(packageManager.getApplicationLabel(any(ApplicationInfo::class.java))).thenAnswer { invocation ->
            val current = activeWorkers.incrementAndGet()
            maxConcurrency.accumulateAndGet(current, ::maxOf)
            try {
                Thread.sleep(5)
                "Label ${invocation.getArgument<ApplicationInfo>(0).packageName}"
            } finally {
                activeWorkers.decrementAndGet()
            }
        }

        val first = InstalledAppsCache.resolvePackages(context, packages)
        assertEquals(packages.size, first.size)
        assertTrue(
            "Expected parallel resolution in resolvePackages (maxConcurrency=${maxConcurrency.get()})",
            maxConcurrency.get() >= 2
        )
        assertTrue(
            "Expected bounded concurrency <= ${InstalledAppsCache.LABEL_RESOLVE_CONCURRENCY}",
            maxConcurrency.get() <= InstalledAppsCache.LABEL_RESOLVE_CONCURRENCY
        )

        val second = InstalledAppsCache.resolvePackages(context, packages)
        assertEquals(first, second)
        verify(packageManager, times(packages.size)).getApplicationInfo(
            anyString(),
            any(PackageManager.ApplicationInfoFlags::class.java)
        )
    }

    @Test
    fun load_invalidationDuringInFlightQuery_preventsStaleCommit() = runTest {
        val appA = appInfo("com.example.alpha", system = false)
        val enteredLabel = CountDownLatch(1)
        val allowFinish = CountDownLatch(1)

        `when`(
            packageManager.queryIntentActivities(
                any(Intent::class.java),
                any(PackageManager.ResolveInfoFlags::class.java)
            )
        ).thenReturn(emptyList())
        `when`(packageManager.getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java)))
            .thenReturn(listOf(appA))
        `when`(packageManager.getApplicationLabel(appA)).thenAnswer {
            enteredLabel.countDown()
            allowFinish.await(5, TimeUnit.SECONDS)
            "Stale Alpha"
        }

        var staleResult: InstalledAppsCache.Snapshot? = null
        val loadJob = launch(Dispatchers.Default) {
            staleResult = InstalledAppsCache.load(context, includeSystemApps = true)
        }
        assertTrue("Query did not reach label resolution", enteredLabel.await(5, TimeUnit.SECONDS))

        InstalledAppsCache.invalidate()
        allowFinish.countDown()
        loadJob.join()

        assertNotNull(staleResult)
        assertNull("Stale in-flight query must not commit after invalidate()", InstalledAppsCache.peek())

        `when`(packageManager.getApplicationLabel(appA)).thenReturn("Fresh Alpha")
        val fresh = InstalledAppsCache.load(context, includeSystemApps = true)
        assertEquals(listOf("Fresh Alpha"), fresh.apps.map { it.label })
        assertSame(fresh, InstalledAppsCache.peek())
    }

    @Test
    fun load_invalidationDuringInFlightSystemUpgrade_preventsStaleCommit() = runTest {
        val userApp = appInfo("com.example.user", system = false)
        val systemApp = appInfo("com.android.system", system = true)

        `when`(
            packageManager.queryIntentActivities(
                any(Intent::class.java),
                any(PackageManager.ResolveInfoFlags::class.java)
            )
        ).thenReturn(emptyList())
        `when`(packageManager.getInstalledApplications(any(PackageManager.ApplicationInfoFlags::class.java)))
            .thenReturn(listOf(userApp, systemApp))
        `when`(packageManager.getApplicationLabel(userApp)).thenReturn("User App")

        InstalledAppsCache.load(context, includeSystemApps = false)

        val enteredSystemLabel = CountDownLatch(1)
        val allowFinish = CountDownLatch(1)
        `when`(packageManager.getApplicationLabel(systemApp)).thenAnswer {
            enteredSystemLabel.countDown()
            allowFinish.await(5, TimeUnit.SECONDS)
            "Stale System"
        }

        val upgradeJob = launch(Dispatchers.Default) {
            InstalledAppsCache.load(context, includeSystemApps = true)
        }
        assertTrue("Upgrade did not reach system label resolution", enteredSystemLabel.await(5, TimeUnit.SECONDS))

        InstalledAppsCache.invalidate()
        allowFinish.countDown()
        upgradeJob.join()

        assertNull("Stale system upgrade must not commit after invalidate()", InstalledAppsCache.peek())
    }

    private fun appInfo(pkg: String, system: Boolean): ApplicationInfo = ApplicationInfo().apply {
        packageName = pkg
        flags = if (system) ApplicationInfo.FLAG_SYSTEM else 0
    }
}
