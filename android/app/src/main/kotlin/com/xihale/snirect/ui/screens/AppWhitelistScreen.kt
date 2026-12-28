package com.xihale.snirect.ui.screens

import android.Manifest
import android.content.pm.PackageManager
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.VisibilityThreshold
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.FilterList
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.toString
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.navigation.NavController
import com.xihale.snirect.R
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.ui.components.AppEmptyState
import com.xihale.snirect.ui.components.AppScreenScaffold
import com.xihale.snirect.ui.components.AppSearchField
import com.xihale.snirect.ui.components.AppTopBarStyle
import com.xihale.snirect.ui.components.InlineWarningBanner
import com.xihale.snirect.ui.components.PendingVpnRestartBanner
import com.xihale.snirect.ui.theme.SnirectMotion
import com.xihale.snirect.ui.theme.SnirectSpacing
import kotlinx.coroutines.launch

@Immutable
data class AppItem(val packageName: String, val label: String, val isSystem: Boolean)

/** Quick category filters for the app list. */
private enum class AppCategoryFilter { All, Browsers, Selected }

@Composable
fun AppWhitelistScreen(navController: NavController, repository: ConfigRepository) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var searchQuery by remember { mutableStateOf("") }
    var showSystemApps by remember { mutableStateOf(false) }
    var sortBySelectedFirst by remember { mutableStateOf(false) }
    var categoryFilter by remember { mutableStateOf(AppCategoryFilter.All) }
    var filterMode by remember { mutableIntStateOf(ConfigRepository.FILTER_MODE_NONE) }
    var whitelistPackages by remember { mutableStateOf(setOf<String>()) }
    var autoExcludedPackages by remember { mutableStateOf(setOf<String>()) }
    val cached = InstalledAppsCache.peek()
    var allApps by remember { mutableStateOf(cached?.apps ?: emptyList()) }
    var browserPackages by remember { mutableStateOf(cached?.browserPackages ?: emptySet()) }
    var isLoading by remember { mutableStateOf(cached == null) }

    LaunchedEffect(Unit) {
        repository.filterMode.collect { filterMode = it }
    }
    LaunchedEffect(Unit) {
        repository.whitelistPackages.collect { whitelistPackages = it }
    }
    LaunchedEffect(Unit) {
        repository.autoExcludedPackages.collect { autoExcludedPackages = it }
    }

    // Permission first, list second: QUERY_ALL_PACKAGES is an install-time
    // (normal) permission — no runtime dialog exists for it. If it is somehow
    // missing we show a notice instead of silently loading a partial list.
    var canQueryPackages by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.QUERY_ALL_PACKAGES
            ) == PackageManager.PERMISSION_GRANTED
        )
    }

    // Re-check on every ON_RESUME: some ROMs expose QUERY_ALL_PACKAGES as a
    // toggle in system settings. Without this the screen would keep showing
    // the no-permission state after the user grants it there, until they
    // manually left and re-entered this screen.
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event != Lifecycle.Event.ON_RESUME) return@LifecycleEventObserver
            canQueryPackages = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.QUERY_ALL_PACKAGES
            ) == PackageManager.PERMISSION_GRANTED
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    LaunchedEffect(canQueryPackages, showSystemApps) {
        if (!canQueryPackages) {
            allApps = emptyList()
            isLoading = false
            return@LaunchedEffect
        }
        val snap = InstalledAppsCache.load(context, includeSystemApps = showSystemApps)
        allApps = snap.apps
        browserPackages = snap.browserPackages
        isLoading = false
    }

    val filteredApps =
        remember(
            searchQuery,
            showSystemApps,
            sortBySelectedFirst,
            categoryFilter,
            browserPackages,
            allApps,
            whitelistPackages
        ) {
            val list = allApps.asSequence()
                .filter { if (!showSystemApps) !it.isSystem else true }
                .filter {
                    when (categoryFilter) {
                        AppCategoryFilter.Browsers -> it.packageName in browserPackages
                        AppCategoryFilter.Selected -> it.packageName in whitelistPackages
                        AppCategoryFilter.All -> true
                    }
                }
                .filter {
                    if (searchQuery.isBlank()) {
                        true
                    } else {
                        it.label.contains(searchQuery, ignoreCase = true) ||
                            it.packageName.contains(searchQuery, ignoreCase = true)
                    }
                }
                .toList()

            if (sortBySelectedFirst) {
                list.sortedWith(
                    compareByDescending<AppItem> { whitelistPackages.contains(it.packageName) }
                        .thenBy { it.label.lowercase() }
                )
            } else {
                list
            }
        }

    AppScreenScaffold(
        title = stringResource(R.string.dialog_select_apps),
        onBack = { navController.popBackStack() },
        backContentDescription = stringResource(R.string.action_back),
        topBarStyle = AppTopBarStyle.Top,
        header = {
            PendingVpnRestartBanner()

            val filterModeLabel = when (filterMode) {
                ConfigRepository.FILTER_MODE_WHITELIST -> stringResource(R.string.option_filter_whitelist)
                ConfigRepository.FILTER_MODE_BLACKLIST -> stringResource(R.string.option_filter_blacklist)
                else -> stringResource(R.string.option_filter_none)
            }
            val effectiveAllowEmpty = filterMode == ConfigRepository.FILTER_MODE_WHITELIST &&
                (whitelistPackages - autoExcludedPackages).isEmpty()

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Surface(
                    shape = CircleShape,
                    color = if (filterMode == ConfigRepository.FILTER_MODE_NONE) {
                        MaterialTheme.colorScheme.surfaceContainerHigh
                    } else {
                        MaterialTheme.colorScheme.secondaryContainer
                    }
                ) {
                    Text(
                        text = stringResource(R.string.filter_mode_active_badge, filterModeLabel),
                        style = MaterialTheme.typography.labelMedium,
                        color = if (filterMode == ConfigRepository.FILTER_MODE_NONE) {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        } else {
                            MaterialTheme.colorScheme.onSecondaryContainer
                        },
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                    )
                }
                if (filterMode == ConfigRepository.FILTER_MODE_NONE) {
                    Text(
                        text = stringResource(R.string.filter_mode_global_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            if (effectiveAllowEmpty) {
                InlineWarningBanner(
                    message = stringResource(R.string.filter_allow_empty_warning)
                )
            }

            // Header Search & Counter
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Box(modifier = Modifier.weight(1f)) {
                    AppSearchField(
                        query = searchQuery,
                        onQueryChange = { searchQuery = it },
                        placeholder = stringResource(R.string.search_apps_placeholder)
                    )
                }

                Column(
                    horizontalAlignment = Alignment.End,
                    verticalArrangement = Arrangement.Center
                ) {
                    Text(
                        text = whitelistPackages.size.toString(),
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        text = stringResource(R.string.setting_whitelist_apps),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            // Quick category filters
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilterChip(
                    selected = categoryFilter == AppCategoryFilter.All,
                    onClick = { categoryFilter = AppCategoryFilter.All },
                    label = { Text(stringResource(R.string.tab_all)) }
                )
                FilterChip(
                    selected = categoryFilter == AppCategoryFilter.Browsers,
                    onClick = { categoryFilter = AppCategoryFilter.Browsers },
                    label = { Text(stringResource(R.string.filter_browsers)) }
                )
                FilterChip(
                    selected = categoryFilter == AppCategoryFilter.Selected,
                    onClick = { categoryFilter = AppCategoryFilter.Selected },
                    label = { Text(stringResource(R.string.filter_selected_apps)) }
                )
            }

            // Controls Bar: System apps switch & Sort button
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 4.dp, vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    // clip before clickable so the ripple stays pill-shaped
                    // instead of a hard rectangle.
                    modifier = Modifier
                        .clip(CircleShape)
                        .clickable { showSystemApps = !showSystemApps }
                ) {
                    Switch(
                        checked = showSystemApps,
                        onCheckedChange = { showSystemApps = it },
                        modifier = Modifier.scale(0.85f)
                    )
                    Text(
                        text = stringResource(R.string.show_system_apps),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }

                TextButton(
                    onClick = { sortBySelectedFirst = !sortBySelectedFirst },
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp)
                ) {
                    Icon(
                        imageVector = Icons.Outlined.FilterList,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = if (sortBySelectedFirst) {
                            stringResource(
                                R.string.sort_selected_first
                            )
                        } else {
                            stringResource(R.string.sort_alphabetical)
                        },
                        style = MaterialTheme.typography.labelMedium
                    )
                }
            }

            // Batch Actions Bar: scoped to currently filtered apps
            val canSelectAll = remember(whitelistPackages, filteredApps) {
                canSelectAllFiltered(whitelistPackages, filteredApps)
            }
            val canClear = remember(whitelistPackages, filteredApps) {
                canClearFiltered(whitelistPackages, filteredApps)
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)
            ) {
                TextButton(
                    enabled = canSelectAll,
                    onClick = {
                        val newSet = selectAllFilteredPackages(whitelistPackages, filteredApps)
                        if (newSet != whitelistPackages) {
                            whitelistPackages = newSet
                            scope.launch { repository.setWhitelistPackages(newSet) }
                        }
                    },
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp)
                ) {
                    Text(
                        text = stringResource(R.string.action_select_all),
                        style = MaterialTheme.typography.labelMedium
                    )
                }
                TextButton(
                    enabled = canClear,
                    onClick = {
                        val newSet = clearFilteredPackages(whitelistPackages, filteredApps)
                        if (newSet != whitelistPackages) {
                            whitelistPackages = newSet
                            scope.launch { repository.setWhitelistPackages(newSet) }
                        }
                    },
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp)
                ) {
                    Text(
                        text = stringResource(R.string.action_clear_selection),
                        style = MaterialTheme.typography.labelMedium
                    )
                }
            }
        }
    ) { padding ->
        val listState = when {
            isLoading -> AppListState.Loading
            !canQueryPackages -> AppListState.NoPermission
            else -> AppListState.Ready
        }

        Crossfade(
            targetState = listState,
            animationSpec = tween(SnirectMotion.MEDIUM_DURATION_MILLIS),
            label = "appListState"
        ) { state ->
            when (state) {
                AppListState.Loading -> {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(padding),
                        contentAlignment = Alignment.Center
                    ) {
                        CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                    }
                }

                AppListState.NoPermission -> {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(padding),
                        contentAlignment = Alignment.Center
                    ) {
                        AppEmptyState(
                            icon = Icons.Outlined.Apps,
                            title = stringResource(R.string.app_list_no_permission_title),
                            supportingText = stringResource(R.string.app_list_no_permission_hint)
                        )
                    }
                }

                AppListState.Ready -> Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(padding)
                ) {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(
                            start = SnirectSpacing.marginMobile,
                            top = SnirectSpacing.gutter,
                            end = SnirectSpacing.marginMobile,
                            bottom = SnirectSpacing.xxLarge
                        ),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        items(filteredApps, key = { it.packageName }) { app ->
                            val isChecked = whitelistPackages.contains(app.packageName)
                            val isAutoExcluded = autoExcludedPackages.contains(app.packageName)
                            AppSelectionItem(
                                app = app,
                                isChecked = isChecked,
                                isAutoExcluded = isAutoExcluded,
                                filterMode = filterMode,
                                onToggle = {
                                    val newSet = if (isChecked) {
                                        whitelistPackages - app.packageName
                                    } else {
                                        whitelistPackages + app.packageName
                                    }
                                    whitelistPackages = newSet
                                    scope.launch { repository.setWhitelistPackages(newSet) }
                                },
                                // Snappier than the default placement spring
                                // (StiffnessMediumLow): reorder/search moves
                                // settle in ~150ms instead of dawdling.
                                modifier = Modifier.animateItem(
                                    placementSpec = spring(
                                        dampingRatio = Spring.DampingRatioNoBouncy,
                                        stiffness = Spring.StiffnessMedium,
                                        visibilityThreshold = IntOffset.VisibilityThreshold
                                    )
                                )
                            )
                        }
                    }

                    // The empty state overlays the always-composed list, so
                    // empty↔non-empty during search doesn't tear the list
                    // down, reset scroll and rebuild it on every keystroke.
                    AnimatedVisibility(
                        visible = filteredApps.isEmpty(),
                        enter = fadeIn(tween(SnirectMotion.MEDIUM_DURATION_MILLIS)),
                        exit = fadeOut(tween(SnirectMotion.EXIT_DURATION_MILLIS))
                    ) {
                        Box(
                            modifier = Modifier.fillMaxSize(),
                            contentAlignment = Alignment.Center
                        ) {
                            val emptySupportingText = when {
                                searchQuery.isNotBlank() -> stringResource(R.string.empty_apps_search_hint)

                                categoryFilter == AppCategoryFilter.Selected -> stringResource(
                                    R.string.empty_apps_selected_hint
                                )

                                categoryFilter == AppCategoryFilter.Browsers -> stringResource(
                                    R.string.empty_apps_browsers_hint
                                )

                                else -> stringResource(R.string.empty_apps_hint)
                            }
                            AppEmptyState(
                                icon = Icons.Outlined.Apps,
                                title = stringResource(R.string.no_apps_found),
                                supportingText = emptySupportingText
                            )
                        }
                    }
                }
            }
        }
    }
}

private enum class AppListState { Loading, NoPermission, Ready }

@Composable
private fun AppSelectionItem(
    app: AppItem,
    isChecked: Boolean,
    isAutoExcluded: Boolean,
    filterMode: Int,
    onToggle: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val icon by produceState<ImageBitmap?>(
        initialValue = InstalledAppsCache.peekIcon(app.packageName),
        key1 = app.packageName
    ) {
        if (value == null) {
            value = InstalledAppsCache.loadIcon(context, app.packageName)
        }
    }

    // Row tint is the only custom bit; the check itself is the platform Checkbox.
    val rowColor by animateColorAsState(
        targetValue = if (isChecked) {
            MaterialTheme.colorScheme.primary.copy(alpha = 0.08f)
        } else {
            MaterialTheme.colorScheme.surfaceContainer
        },
        animationSpec = tween(SnirectMotion.SMALL_DURATION_MILLIS),
        label = "appRowColor"
    )

    // onClick on the Surface itself: a clickable on the passed-in modifier
    // draws its ripple OUTSIDE the surface's shape clip — a square highlight
    // sticking out past the rounded card. Surface(onClick) clips it.
    Surface(
        onClick = onToggle,
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = rowColor
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // App Icon Container
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                modifier = Modifier.size(44.dp)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    val resolvedIcon = icon
                    if (resolvedIcon != null) {
                        Image(
                            bitmap = resolvedIcon,
                            contentDescription = app.label,
                            modifier = Modifier.size(32.dp)
                        )
                    } else {
                        Icon(
                            imageVector = Icons.Outlined.Apps,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.secondary,
                            modifier = Modifier.size(24.dp)
                        )
                    }
                }
            }

            // Labels
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = app.label,
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    if (app.isSystem) {
                        Surface(
                            shape = RoundedCornerShape(6.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerHighest
                        ) {
                            Text(
                                text = stringResource(R.string.label_system_short),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp)
                            )
                        }
                    }
                }

                Text(
                    text = app.packageName,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )

                if (isAutoExcludedConflict(isChecked, isAutoExcluded, filterMode)) {
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = MaterialTheme.colorScheme.errorContainer,
                        modifier = Modifier.padding(top = 2.dp)
                    ) {
                        Text(
                            text = stringResource(R.string.badge_auto_excluded_conflict),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                        )
                    }
                }
            }

            Checkbox(
                checked = isChecked,
                onCheckedChange = null
            )
        }
    }
}

internal fun selectAllFilteredPackages(currentSelected: Set<String>, filteredApps: List<AppItem>): Set<String> {
    if (filteredApps.isEmpty()) return currentSelected
    return currentSelected + filteredApps.map { it.packageName }
}

internal fun clearFilteredPackages(currentSelected: Set<String>, filteredApps: List<AppItem>): Set<String> {
    if (filteredApps.isEmpty()) return currentSelected
    return currentSelected - filteredApps.map { it.packageName }.toSet()
}

internal fun canSelectAllFiltered(currentSelected: Set<String>, filteredApps: List<AppItem>): Boolean =
    filteredApps.any { it.packageName !in currentSelected }

internal fun canClearFiltered(currentSelected: Set<String>, filteredApps: List<AppItem>): Boolean =
    filteredApps.any { it.packageName in currentSelected }

internal fun isAutoExcludedConflict(isSelected: Boolean, isAutoExcluded: Boolean, filterMode: Int): Boolean =
    isSelected && isAutoExcluded && filterMode == ConfigRepository.FILTER_MODE_WHITELIST
