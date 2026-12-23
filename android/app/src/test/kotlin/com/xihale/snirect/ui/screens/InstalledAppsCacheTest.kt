package com.xihale.snirect.ui.screens

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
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

    private fun appInfo(pkg: String, system: Boolean): ApplicationInfo =
        ApplicationInfo().apply {
            packageName = pkg
            flags = if (system) ApplicationInfo.FLAG_SYSTEM else 0
        }
}
