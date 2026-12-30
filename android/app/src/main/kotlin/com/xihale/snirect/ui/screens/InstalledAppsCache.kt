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
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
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
    internal const val LABEL_RESOLVE_CONCURRENCY = 4
    private const val PARALLEL_THRESHOLD = 8
    private const val ICON_SIZE_PX = 96
    private val APP_LABEL_COMPARATOR: Comparator<AppItem> = compareBy(String.CASE_INSENSITIVE_ORDER) { it.label }

    data class Snapshot(
        val apps: List<AppItem>,
        val browserPackages: Set<String>,
        val includesSystemApps: Boolean = true
    )

    private data class QueryResult(val snapshot: Snapshot, val pendingSystemApps: List<ApplicationInfo>?)

    private sealed interface LoadPlan {
        data class Hit(val snapshot: Snapshot) : LoadPlan
        data class Upgrade(val base: Snapshot, val pending: List<ApplicationInfo>, val generation: Long) : LoadPlan
        data class Query(val generation: Long) : LoadPlan
    }

    private val mutex = Mutex()
    private val stateLock = Any()
    private var generation = 0L

    @Volatile private var snapshot: Snapshot? = null

    @Volatile private var pendingSystemApps: List<ApplicationInfo>? = null
    private val resolvedPackageCache = ConcurrentHashMap<String, AppItem>()
    private val iconCache = LruCache<String, ImageBitmap>(ICON_CACHE_MAX_ENTRIES)

    fun peek(): Snapshot? = snapshot

    fun peekIcon(packageName: String): ImageBitmap? = iconCache.get(packageName)

    fun invalidate() {
        synchronized(stateLock) {
            generation++
            snapshot = null
            pendingSystemApps = null
            resolvedPackageCache.clear()
            iconCache.evictAll()
        }
    }

    suspend fun load(context: Context, includeSystemApps: Boolean = true): Snapshot {
        val fastHit = snapshot
        if (fastHit != null && (!includeSystemApps || fastHit.includesSystemApps)) {
            return fastHit
        }

        val plan = mutex.withLock {
            synchronized(stateLock) {
                val existing = snapshot
                if (existing != null && (!includeSystemApps || existing.includesSystemApps)) {
                    LoadPlan.Hit(existing)
                } else {
                    val pending = pendingSystemApps
                    if (existing != null && !existing.includesSystemApps && includeSystemApps && pending != null) {
                        LoadPlan.Upgrade(existing, pending, generation)
                    } else {
                        LoadPlan.Query(generation)
                    }
                }
            }
        }

        return when (plan) {
            is LoadPlan.Hit -> plan.snapshot

            is LoadPlan.Upgrade -> {
                val systemApps = withContext(Dispatchers.IO) {
                    resolveAppItems(context.packageManager, plan.pending, isSystem = true)
                }
                val mergedApps = (plan.base.apps + systemApps).sortedWith(APP_LABEL_COMPARATOR)
                val upgraded = plan.base.copy(apps = mergedApps, includesSystemApps = true)
                commitLoadResult(plan.generation, upgraded, pending = null)
            }

            is LoadPlan.Query -> {
                val result = withContext(Dispatchers.IO) { query(context, includeSystemApps) }
                commitLoadResult(plan.generation, result.snapshot, result.pendingSystemApps)
            }
        }
    }

    private suspend fun commitLoadResult(
        startGeneration: Long,
        candidate: Snapshot,
        pending: List<ApplicationInfo>?
    ): Snapshot = mutex.withLock {
        synchronized(stateLock) {
            if (generation != startGeneration) {
                candidate
            } else {
                val current = snapshot
                when {
                    current != null && current.includesSystemApps -> current

                    current != null && !candidate.includesSystemApps -> current

                    else -> {
                        snapshot = candidate
                        pendingSystemApps = pending
                        candidate
                    }
                }
            }
        }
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
        val remaining: List<String>
        if (warm != null) {
            val byPackage = warm.apps.associateBy { it.packageName }
            if (warm.includesSystemApps) {
                return packages.mapNotNull { pkg -> byPackage[pkg]?.let { pkg to it } }.toMap()
            }
            val hits = HashMap<String, AppItem>(packages.size)
            val misses = ArrayList<String>()
            for (pkg in packages) {
                val cached = byPackage[pkg] ?: resolvedPackageCache[pkg]
                if (cached != null) {
                    hits[pkg] = cached
                } else {
                    misses.add(pkg)
                }
            }
            if (misses.isEmpty()) return hits
            cachedHits = hits
            remaining = misses
        } else {
            val hits = HashMap<String, AppItem>(packages.size)
            val misses = ArrayList<String>()
            for (pkg in packages) {
                val cached = resolvedPackageCache[pkg]
                if (cached != null) {
                    hits[pkg] = cached
                } else {
                    misses.add(pkg)
                }
            }
            if (misses.isEmpty()) return hits
            cachedHits = hits
            remaining = misses
        }

        val startGeneration = synchronized(stateLock) { generation }
        val resolved = withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val entries = mapBoundedParallel(remaining) { pkg ->
                try {
                    currentCoroutineContext().ensureActive()
                    val info = getApplicationInfoNoMeta(pm, pkg)
                    currentCoroutineContext().ensureActive()
                    pkg to AppItem(
                        packageName = info.packageName,
                        label = pm.getApplicationLabel(info).toString(),
                        isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (_: PackageManager.NameNotFoundException) {
                    // Package may have been uninstalled; caller falls back to packageName.
                    null
                } catch (_: Exception) {
                    // Defensive fallback to packageName.
                    null
                }
            }
            buildMap(entries.size) {
                for (entry in entries) {
                    if (entry != null) {
                        put(entry.first, entry.second)
                    }
                }
            }
        }

        if (resolved.isNotEmpty()) {
            synchronized(stateLock) {
                if (generation == startGeneration) {
                    resolvedPackageCache.putAll(resolved)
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
                    apps = userApps.sortedWith(APP_LABEL_COMPARATOR),
                    browserPackages = browsers,
                    includesSystemApps = false
                ),
                pendingSystemApps = systemInfos
            )
        }

        val systemApps = resolveAppItems(pm, systemInfos, isSystem = true)
        val apps = (userApps + systemApps).sortedWith(APP_LABEL_COMPARATOR)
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
    ): List<AppItem> = mapBoundedParallel(infos) { info ->
        currentCoroutineContext().ensureActive()
        AppItem(
            packageName = info.packageName,
            label = pm.getApplicationLabel(info).toString(),
            isSystem = isSystem
        )
    }

    private suspend fun <T, R> mapBoundedParallel(items: List<T>, transform: suspend (T) -> R): List<R> {
        if (items.isEmpty()) return emptyList()
        if (items.size <= PARALLEL_THRESHOLD) {
            return items.map { item ->
                currentCoroutineContext().ensureActive()
                transform(item)
            }
        }

        val results = arrayOfNulls<Any?>(items.size)
        val nextIndex = AtomicInteger(0)
        val workerCount = minOf(LABEL_RESOLVE_CONCURRENCY, items.size)

        coroutineScope {
            repeat(workerCount) {
                launch(Dispatchers.IO) {
                    while (true) {
                        currentCoroutineContext().ensureActive()
                        val idx = nextIndex.getAndIncrement()
                        if (idx >= items.size) break
                        results[idx] = transform(items[idx])
                    }
                }
            }
        }

        @Suppress("UNCHECKED_CAST")
        return List(items.size) { results[it] as R }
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
