package com.xihale.snirect.ui.screens

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.ResolveInfo
import android.net.Uri
import android.os.Build
import android.util.LruCache
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.core.graphics.drawable.toBitmap
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Process-lifetime cache of the installed-app metadata list with bounded lazy
 * icon decoding. Metadata snapshots are retained until the process dies (or
 * [invalidate] is called), while app icons are rasterized on demand into a
 * 64-entry [LruCache] to keep background bitmap memory bounded.
 */
object InstalledAppsCache {
    internal const val ICON_CACHE_MAX_ENTRIES = 64
    private const val ICON_SIZE_PX = 96

    data class Snapshot(
        val apps: List<AppItem>,
        val browserPackages: Set<String>,
    )

    private val mutex = Mutex()
    @Volatile private var snapshot: Snapshot? = null
    private val iconCache = LruCache<String, ImageBitmap>(ICON_CACHE_MAX_ENTRIES)

    fun peek(): Snapshot? = snapshot

    fun peekIcon(packageName: String): ImageBitmap? = iconCache.get(packageName)

    fun invalidate() {
        snapshot = null
        iconCache.evictAll()
    }

    suspend fun load(context: Context): Snapshot = mutex.withLock {
        snapshot?.let { return it }
        val result = withContext(Dispatchers.IO) { query(context) }
        snapshot = result
        result
    }

    suspend fun loadIcon(context: Context, packageName: String): ImageBitmap? {
        iconCache.get(packageName)?.let { return it }
        return withContext(Dispatchers.IO) {
            iconCache.get(packageName)?.let { return@withContext it }
            val bitmap = try {
                context.packageManager
                    .getApplicationIcon(packageName)
                    .toBitmap(ICON_SIZE_PX, ICON_SIZE_PX)
                    .asImageBitmap()
            } catch (e: CancellationException) {
                throw e
            } catch (_: PackageManager.NameNotFoundException) {
                null
            } catch (_: Exception) {
                null
            }
            if (bitmap != null) {
                iconCache.put(packageName, bitmap)
            }
            bitmap
        }
    }

    suspend fun resolvePackages(
        context: Context,
        packages: Set<String>,
    ): Map<String, AppItem> {
        if (packages.isEmpty()) return emptyMap()

        peek()?.let { warm ->
            val byPackage = warm.apps.associateBy { it.packageName }
            return packages.mapNotNull { pkg -> byPackage[pkg]?.let { pkg to it } }.toMap()
        }

        return withContext(Dispatchers.IO) {
            val pm = context.packageManager
            buildMap(packages.size) {
                for (pkg in packages) {
                    try {
                        val info = getApplicationInfoNoMeta(pm, pkg)
                        put(
                            pkg,
                            AppItem(
                                packageName = info.packageName,
                                label = pm.getApplicationLabel(info).toString(),
                                isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                            )
                        )
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: PackageManager.NameNotFoundException) {
                        // Package may have been uninstalled; caller falls back to packageName.
                    } catch (_: Exception) {
                        // Defensive fallback to packageName.
                    }
                }
            }
        }
    }

    private fun query(context: Context): Snapshot {
        val pm = context.packageManager
        val browserIntent = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com"))
            .addCategory(Intent.CATEGORY_BROWSABLE)
        val browsers = queryIntentActivitiesMatchAll(pm, browserIntent)
            .mapNotNull { it.activityInfo?.packageName }
            .toSet()

        val apps = getInstalledApplicationsNoMeta(pm)
            .map { info ->
                AppItem(
                    packageName = info.packageName,
                    label = pm.getApplicationLabel(info).toString(),
                    isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                )
            }
            .sortedBy { it.label.lowercase() }

        return Snapshot(apps = apps, browserPackages = browsers)
    }

    private fun queryIntentActivitiesMatchAll(
        pm: PackageManager,
        intent: Intent,
    ): List<ResolveInfo> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(
                intent,
                PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong()),
            )
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(intent, PackageManager.MATCH_ALL)
        }

    private fun getInstalledApplicationsNoMeta(pm: PackageManager): List<ApplicationInfo> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledApplications(0)
        }

    private fun getApplicationInfoNoMeta(pm: PackageManager, packageName: String): ApplicationInfo =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.getApplicationInfo(packageName, 0)
        }
}
