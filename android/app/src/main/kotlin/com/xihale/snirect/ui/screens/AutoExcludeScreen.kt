package com.xihale.snirect.ui.screens

import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import com.xihale.snirect.R
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.ui.components.AppEmptyState
import com.xihale.snirect.ui.components.AppIcon
import com.xihale.snirect.ui.components.AppScreenScaffold
import com.xihale.snirect.ui.components.AppSearchField
import com.xihale.snirect.ui.components.AppTopBarStyle
import com.xihale.snirect.ui.components.PendingVpnRestartBanner
import com.xihale.snirect.ui.components.rememberInstalledAppsState
import com.xihale.snirect.ui.theme.SnirectSpacing
import kotlinx.coroutines.launch

/**
 * Review screen for apps the engine auto-excluded (cert-pinned clients that
 * kept rejecting the proxy certificate). Removal immediately un-excludes the
 * app: the next VPN start captures it again.
 */
@Composable
fun AutoExcludeScreen(navController: NavController, repository: ConfigRepository) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var excluded by remember { mutableStateOf(setOf<String>()) }
    var appInfo by remember { mutableStateOf<Map<String, AppItem>>(emptyMap()) }
    var showAddPicker by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        repository.autoExcludedPackages.collect { excluded = it }
    }
    LaunchedEffect(excluded) {
        appInfo = InstalledAppsCache.resolvePackages(context, excluded)
    }

    if (showAddPicker) {
        AutoExcludeAppPickerDialog(
            excludedPackages = excluded,
            onPick = { app ->
                val updated = excluded + app.packageName
                scope.launch { repository.setAutoExcludedPackages(updated) }
                Toast.makeText(
                    context,
                    context.getString(R.string.auto_exclude_added, app.label),
                    Toast.LENGTH_SHORT
                ).show()
            },
            onDismiss = { showAddPicker = false }
        )
    }

    AppScreenScaffold(
        title = stringResource(R.string.auto_exclude_title),
        onBack = { navController.popBackStack() },
        backContentDescription = stringResource(R.string.action_back),
        topBarStyle = AppTopBarStyle.Top,
        header = {
            PendingVpnRestartBanner()
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = stringResource(R.string.auto_exclude_apps_count, excluded.size),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.primary
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    TextButton(onClick = { showAddPicker = true }) {
                        Icon(
                            imageVector = Icons.Outlined.Add,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(stringResource(R.string.action_add))
                    }
                    if (excluded.isNotEmpty()) {
                        TextButton(onClick = {
                            scope.launch { repository.setAutoExcludedPackages(emptySet()) }
                        }) {
                            Text(stringResource(R.string.auto_exclude_clear_all))
                        }
                    }
                }
            }
        }
    ) { padding ->
        if (excluded.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding),
                contentAlignment = Alignment.Center
            ) {
                AppEmptyState(
                    icon = Icons.Outlined.Shield,
                    title = stringResource(R.string.auto_exclude_empty_title),
                    supportingText = stringResource(R.string.auto_exclude_empty_hint)
                )
            }
            return@AppScreenScaffold
        }

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
            contentPadding = PaddingValues(
                start = SnirectSpacing.marginMobile,
                top = SnirectSpacing.gutter,
                end = SnirectSpacing.marginMobile,
                bottom = SnirectSpacing.xxLarge
            ),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            items(excluded.sorted(), key = { it }) { pkg ->
                val info = appInfo[pkg]
                val displayLabel = info?.label ?: pkg
                AutoExcludeItem(
                    packageName = pkg,
                    label = displayLabel,
                    onRemove = {
                        scope.launch { repository.setAutoExcludedPackages(excluded - pkg) }
                        Toast.makeText(
                            context,
                            context.getString(R.string.auto_exclude_removed, displayLabel),
                            Toast.LENGTH_SHORT
                        ).show()
                    }
                )
            }
        }
    }
}

@Composable
private fun AutoExcludeItem(packageName: String, label: String, onRemove: () -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            AppIcon(
                packageName = packageName,
                contentDescription = label
            )

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = label,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = packageName,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            IconButton(onClick = onRemove) {
                Icon(
                    imageVector = Icons.Outlined.Close,
                    contentDescription = stringResource(R.string.action_remove),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun AutoExcludeAppPickerDialog(
    excludedPackages: Set<String>,
    onPick: (AppItem) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    var searchQuery by remember { mutableStateOf("") }
    var showSystemApps by remember { mutableStateOf(false) }

    val appsState = rememberInstalledAppsState(includeSystemApps = showSystemApps)

    val candidates = remember(appsState.allApps, excludedPackages, searchQuery, showSystemApps, context.packageName) {
        filterAutoExcludePickerApps(
            allApps = appsState.allApps,
            excludedPackages = excludedPackages,
            ownPackageName = context.packageName,
            searchQuery = searchQuery,
            showSystemApps = showSystemApps
        )
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.auto_exclude_add_dialog_title)) },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                when {
                    !appsState.canQueryPackages -> {
                        AppEmptyState(
                            icon = Icons.Outlined.Apps,
                            title = stringResource(R.string.app_list_no_permission_title),
                            supportingText = stringResource(R.string.app_list_no_permission_hint)
                        )
                    }

                    appsState.isLoading -> {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(200.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                        }
                    }

                    else -> {
                        AppSearchField(
                            query = searchQuery,
                            onQueryChange = { searchQuery = it },
                            placeholder = stringResource(R.string.search_apps_placeholder)
                        )

                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier
                                .clip(CircleShape)
                                .clickable { showSystemApps = !showSystemApps }
                        ) {
                            Switch(
                                checked = showSystemApps,
                                onCheckedChange = { showSystemApps = it },
                                modifier = Modifier.scale(0.8f)
                            )
                            Text(
                                text = stringResource(R.string.show_system_apps),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }

                        if (candidates.isEmpty()) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(180.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    text = stringResource(R.string.no_apps_found),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        } else {
                            LazyColumn(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(max = 320.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                items(candidates, key = { it.packageName }) { app ->
                                    AutoExcludePickerItem(
                                        app = app,
                                        onClick = { onPick(app) }
                                    )
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_close))
            }
        }
    )
}

@Composable
private fun AutoExcludePickerItem(app: AppItem, onClick: () -> Unit) {
    Surface(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            AppIcon(
                packageName = app.packageName,
                contentDescription = app.label,
                containerSize = 36.dp,
                cornerRadius = 10.dp,
                containerColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                imageSize = 26.dp,
                fallbackIconSize = 20.dp
            )

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = app.label,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = app.packageName,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

internal fun filterAutoExcludePickerApps(
    allApps: List<AppItem>,
    excludedPackages: Set<String>,
    ownPackageName: String,
    searchQuery: String,
    showSystemApps: Boolean
): List<AppItem> = allApps.asSequence()
    .filter { it.packageName != ownPackageName }
    .filter { it.packageName !in excludedPackages }
    .filter { showSystemApps || !it.isSystem }
    .filter {
        if (searchQuery.isBlank()) {
            true
        } else {
            it.label.contains(searchQuery, ignoreCase = true) ||
                it.packageName.contains(searchQuery, ignoreCase = true)
        }
    }
    .toList()
