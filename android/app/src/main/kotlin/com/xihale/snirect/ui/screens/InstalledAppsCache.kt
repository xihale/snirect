package com.xihale.snirect.ui.screens

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.ResolveInfo
import android.os.Build
import android.util.LruCache
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.core.graphics.drawable.toBitmap
import androidx.core.net.toUri
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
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
        val includesSystemApps: Boolean = true
    )

    private data class QueryResult(val snapshot: Snapshot, val pendingSystemApps: List<ApplicationInfo>?)

    private val mutex = Mutex()

    @Volatile private var snapshot: Snapshot? = null

    @Volatile private var pendingSystemApps: List<ApplicationInfo>? = null
    private val iconCache = LruCache<String, ImageBitmap>(ICON_CACHE_MAX_ENTRIES)

    fun peek(): Snapshot? = snapshot

    fun peekIcon(packageName: String): ImageBitmap? = iconCache.get(packageName)

    fun invalidate() {
        snapshot = null
        pendingSystemApps = null
        iconCache.evictAll()
    }

    suspend fun load(context: Context, includeSystemApps: Boolean = true): Snapshot = mutex.withLock {
        val existing = snapshot
        if (existing != null && (!includeSystemApps || existing.includesSystemApps)) {
            return existing
        }

        val pending = pendingSystemApps
        if (existing != null && !existing.includesSystemApps && includeSystemApps && pending != null) {
            val systemApps = withContext(Dispatchers.IO) {
                resolveAppItems(context.packageManager, pending, isSystem = true)
            }
            val mergedApps = (existing.apps + systemApps).sortedBy { it.label.lowercase() }
            val upgraded = existing.copy(apps = mergedApps, includesSystemApps = true)
            snapshot = upgraded
            pendingSystemApps = null
            return upgraded
        }

        val result = withContext(Dispatchers.IO) { query(context, includeSystemApps) }
        snapshot = result.snapshot
        pendingSystemApps = result.pendingSystemApps
        result.snapshot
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

    suspend fun resolvePackages(context: Context, packages: Set<String>): Map<String, AppItem> {
        if (packages.isEmpty()) return emptyMap()

        val warm = peek()
        val cachedHits: Map<String, AppItem>
        val remaining: Set<String>
        if (warm != null) {
            val byPackage = warm.apps.associateBy { it.packageName }
            if (warm.includesSystemApps) {
                return packages.mapNotNull { pkg -> byPackage[pkg]?.let { pkg to it } }.toMap()
            }
            cachedHits = packages.mapNotNull { pkg -> byPackage[pkg]?.let { pkg to it } }.toMap()
            remaining = packages - cachedHits.keys
            if (remaining.isEmpty()) return cachedHits
        } else {
            cachedHits = emptyMap()
            remaining = packages
        }

        val resolved = withContext(Dispatchers.IO) {
            val pm = context.packageManager
            buildMap(remaining.size) {
                for (pkg in remaining) {
                    try {
                        val info = getApplicationInfoNoMeta(pm, pkg)
                        put(
                            pkg,
                            AppItem(
                                packageName = info.packageName,
                                label = pm.getApplicationLabel(info).toString(),
                                isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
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

        return if (cachedHits.isEmpty()) resolved else cachedHits + resolved
    }

    private suspend fun query(context: Context, includeSystemApps: Boolean): QueryResult {
        val pm = context.packageManager
        val browserIntent = Intent(Intent.ACTION_VIEW, "https://example.com".toUri())
            .addCategory(Intent.CATEGORY_BROWSABLE)
        val browsers = queryIntentActivitiesMatchAll(pm, browserIntent)
            .mapNotNull { it.activityInfo?.packageName }
            .toSet()

        val (systemInfos, userInfos) = getInstalledApplicationsNoMeta(pm)
            .partition { (it.flags and ApplicationInfo.FLAG_SYSTEM) != 0 }

        val userApps = resolveAppItems(pm, userInfos, isSystem = false)
        if (!includeSystemApps) {
            return QueryResult(
                snapshot = Snapshot(
                    apps = userApps.sortedBy { it.label.lowercase() },
                    browserPackages = browsers,
                    includesSystemApps = false
                ),
                pendingSystemApps = systemInfos
            )
        }

        val systemApps = resolveAppItems(pm, systemInfos, isSystem = true)
        val apps = (userApps + systemApps).sortedBy { it.label.lowercase() }
        return QueryResult(
            snapshot = Snapshot(
                apps = apps,
                browserPackages = browsers,
                includesSystemApps = true
            ),
            pendingSystemApps = null
        )
    }

    private suspend fun resolveAppItems(
        pm: PackageManager,
        infos: List<ApplicationInfo>,
        isSystem: Boolean
    ): List<AppItem> = infos.map { info ->
        currentCoroutineContext().ensureActive()
        AppItem(
            packageName = info.packageName,
            label = pm.getApplicationLabel(info).toString(),
            isSystem = isSystem
        )
    }

    private fun queryIntentActivitiesMatchAll(pm: PackageManager, intent: Intent): List<ResolveInfo> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(
                intent,
                PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong())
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
