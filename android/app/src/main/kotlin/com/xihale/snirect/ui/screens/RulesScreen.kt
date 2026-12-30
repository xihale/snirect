package com.xihale.snirect.ui.screens

import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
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
import androidx.compose.foundation.shape.CornerSize
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Rule
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Block
import androidx.compose.material.icons.outlined.CloudSync
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.RestartAlt
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavController
import com.xihale.snirect.R
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.data.repository.RuleSyncMetadata
import com.xihale.snirect.ktlib.SnirectClient
import com.xihale.snirect.ui.components.AppEmptyState
import com.xihale.snirect.ui.components.AppScreenScaffold
import com.xihale.snirect.ui.components.SettingsGroup
import com.xihale.snirect.ui.theme.SnirectSpacing
import com.xihale.snirect.util.AppLogger
import com.xihale.snirect.util.CustomRuleEntry
import com.xihale.snirect.util.CustomRulesOverlayCodec
import com.xihale.snirect.util.ParsedCustomRulesState
import com.xihale.snirect.util.RuleValidator
import java.net.URI
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun RulesScreen(navController: NavController, repository: ConfigRepository) {
    val context = LocalContext.current
    val resources = LocalResources.current
    val scope = rememberCoroutineScope()

    var customRulesJson by remember { mutableStateOf("") }
    var parsedOverlayState by remember { mutableStateOf(ParsedCustomRulesState()) }
    var excludeDomains by remember { mutableStateOf<List<String>>(emptyList()) }
    var ruleUpdateUrls by remember { mutableStateOf<List<String>>(emptyList()) }
    var syncMetadata by remember { mutableStateOf(RuleSyncMetadata()) }

    var syncingUpstream by remember { mutableStateOf(false) }
    var resettingUpstream by remember { mutableStateOf(false) }
    var upstreamError by remember { mutableStateOf<String?>(null) }
    var showResetUpstreamDialog by remember { mutableStateOf(false) }

    var mutatingCustomRules by remember { mutableStateOf(false) }
    var ruleActionError by remember { mutableStateOf<String?>(null) }
    var showRuleDialog by remember { mutableStateOf(false) }
    var editingRule by remember { mutableStateOf<CustomRuleEntry?>(null) }

    var showExcludeDialog by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        repository.customRulesJson.collectLatest { raw ->
            customRulesJson = raw
            parsedOverlayState = withContext(Dispatchers.Default) {
                CustomRulesOverlayCodec.parseState(raw)
            }
        }
    }
    LaunchedEffect(Unit) { repository.excludeDomains.collect { excludeDomains = it } }
    LaunchedEffect(Unit) { repository.ruleUpdateUrls.collect { ruleUpdateUrls = it } }
    LaunchedEffect(Unit) { repository.lastRuleSyncMetadata.collect { syncMetadata = it } }

    val overlay = parsedOverlayState.overlay
    val customEntries = parsedOverlayState.entries
    val overlayParseError = parsedOverlayState.parseError

    val isUpstreamBusy = syncingUpstream || resettingUpstream

    suspend fun applyRulesAndPersist(
        nextCustomRulesJson: String = customRulesJson,
        nextExcludeDomains: List<String> = excludeDomains,
        persist: suspend () -> Unit
    ) {
        reloadAndPersistRules(
            customRulesJson = nextCustomRulesJson,
            excludeDomains = nextExcludeDomains,
            reload = { json, excludes ->
                SnirectClient.from(context).reloadRules(
                    customRulesJson = json,
                    excludeDomains = excludes
                )
            },
            persist = persist
        )
    }

    fun launchRuleMutation(
        errorLogTag: String,
        nextCustomRulesJson: String = customRulesJson,
        nextExcludeDomains: List<String> = excludeDomains,
        persist: suspend () -> Unit
    ) {
        ruleActionError = null
        scope.launch {
            try {
                applyRulesAndPersist(
                    nextCustomRulesJson = nextCustomRulesJson,
                    nextExcludeDomains = nextExcludeDomains,
                    persist = persist
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                AppLogger.e(errorLogTag, e)
                ruleActionError = formatRuleErrorMessage(e)
            }
        }
    }

    val listItems = remember(customEntries, excludeDomains) {
        buildRulesListItems(customEntries = customEntries, excludeDomains = excludeDomains)
    }

    AppScreenScaffold(
        title = stringResource(R.string.rules_title),
        onBack = { navController.popBackStack() },
        backContentDescription = stringResource(R.string.action_back)
    ) { padding ->
        val topCardShape = MaterialTheme.shapes.medium.copy(
            bottomStart = CornerSize(0.dp),
            bottomEnd = CornerSize(0.dp)
        )
        val bottomCardShape = MaterialTheme.shapes.medium.copy(
            topStart = CornerSize(0.dp),
            topEnd = CornerSize(0.dp)
        )

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
            contentPadding = PaddingValues(
                horizontal = SnirectSpacing.marginMobile,
                vertical = SnirectSpacing.medium
            )
        ) {
            items(
                items = listItems,
                key = { it.key },
                contentType = { it.contentType }
            ) { item ->
                when (item) {
                    RulesListItem.UpstreamGroup -> {
                        // 1. UPSTREAM RULES GROUP
                        SettingsGroup(title = stringResource(R.string.rules_group_upstream)) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(12.dp)
                            ) {
                                if (syncMetadata.hasSynced) {
                                    val formattedTime = remember(syncMetadata.syncedAtMs) {
                                        DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
                                            .format(Date(syncMetadata.syncedAtMs))
                                    }
                                    val sourceLabel = remember(syncMetadata.sourceUrl) {
                                        formatSyncSource(syncMetadata.sourceUrl)
                                    }
                                    Text(
                                        text = stringResource(
                                            R.string.rules_upstream_synced_counts,
                                            syncMetadata.hostsCount,
                                            syncMetadata.alterCount
                                        ),
                                        style = MaterialTheme.typography.titleSmall,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    if (sourceLabel.isNotBlank()) {
                                        Text(
                                            text = stringResource(R.string.rules_upstream_source, sourceLabel),
                                            style = MaterialTheme.typography.bodySmall.copy(
                                                fontFamily = FontFamily.Monospace
                                            ),
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                    Text(
                                        text = stringResource(R.string.rules_upstream_last_sync, formattedTime),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                } else {
                                    Text(
                                        text = stringResource(R.string.rules_upstream_bundled_status),
                                        style = MaterialTheme.typography.titleSmall,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    Text(
                                        text = stringResource(R.string.rules_upstream_desc),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }

                                upstreamError?.let { err ->
                                    Text(
                                        text = err,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.error
                                    )
                                }

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Button(
                                        onClick = {
                                            if (isUpstreamBusy) return@Button
                                            syncingUpstream = true
                                            upstreamError = null
                                            scope.launch {
                                                try {
                                                    val info = SnirectClient.from(context)
                                                        .syncUpstreamRules(ruleUpdateUrls)
                                                    val meta = RuleSyncMetadata(
                                                        syncedAtMs = System.currentTimeMillis(),
                                                        sourceUrl = info.sourceUrl,
                                                        hostsCount = info.hostsCount,
                                                        alterCount = info.alterCount
                                                    )
                                                    repository.setLastRuleSyncMetadata(meta)
                                                    Toast.makeText(
                                                        context,
                                                        resources.getString(
                                                            R.string.rules_upstream_sync_success,
                                                            info.hostsCount,
                                                            info.alterCount
                                                        ),
                                                        Toast.LENGTH_SHORT
                                                    ).show()
                                                } catch (e: Exception) {
                                                    AppLogger.e("upstream rules sync failed", e)
                                                    upstreamError = e.message ?: e.toString()
                                                } finally {
                                                    syncingUpstream = false
                                                }
                                            }
                                        },
                                        enabled = !isUpstreamBusy,
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        if (syncingUpstream) {
                                            CircularProgressIndicator(
                                                modifier = Modifier.size(16.dp),
                                                strokeWidth = 2.dp,
                                                color = MaterialTheme.colorScheme.onPrimary
                                            )
                                            Spacer(modifier = Modifier.width(8.dp))
                                            Text(stringResource(R.string.rules_action_syncing))
                                        } else {
                                            Icon(
                                                Icons.Outlined.CloudSync,
                                                contentDescription = null,
                                                modifier = Modifier.size(18.dp)
                                            )
                                            Spacer(modifier = Modifier.width(8.dp))
                                            Text(stringResource(R.string.rules_action_sync_now))
                                        }
                                    }

                                    OutlinedButton(
                                        onClick = { showResetUpstreamDialog = true },
                                        enabled = !isUpstreamBusy
                                    ) {
                                        if (resettingUpstream) {
                                            CircularProgressIndicator(
                                                modifier = Modifier.size(16.dp),
                                                strokeWidth = 2.dp
                                            )
                                        } else {
                                            Icon(
                                                Icons.Outlined.RestartAlt,
                                                contentDescription = null,
                                                modifier = Modifier.size(18.dp)
                                            )
                                        }
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text(stringResource(R.string.rules_action_reset_bundled))
                                    }
                                }
                            }
                        }
                    }

                    RulesListItem.CustomRulesHeader -> {
                        // 2. CUSTOM RULES GROUP
                        SegmentedSectionHeader(
                            title = stringResource(R.string.rules_group_custom),
                            shape = topCardShape,
                            modifier = Modifier.padding(top = SnirectSpacing.large)
                        ) {
                            if (overlayParseError != null) {
                                Text(
                                    text = overlayParseError,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
                                )
                            }

                            ruleActionError?.let { err ->
                                Text(
                                    text = err,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
                                )
                            }
                        }
                    }

                    RulesListItem.CustomRulesEmpty -> {
                        SegmentedEmptyStateRow(
                            icon = Icons.AutoMirrored.Outlined.Rule,
                            title = stringResource(R.string.rules_custom_empty_title),
                            supportingText = stringResource(R.string.rules_custom_empty_hint)
                        )
                    }

                    is RulesListItem.CustomRule -> {
                        SegmentedRowContainer(showTopDivider = item.showTopDivider) {
                            CustomRuleRow(
                                entry = item.entry,
                                deleteEnabled = !mutatingCustomRules,
                                onEdit = {
                                    if (mutatingCustomRules) return@CustomRuleRow
                                    ruleActionError = null
                                    editingRule = item.entry
                                    showRuleDialog = true
                                },
                                onDelete = {
                                    if (mutatingCustomRules) return@CustomRuleRow
                                    mutatingCustomRules = true
                                    ruleActionError = null
                                    val snapshotOverlay = overlay
                                    val targetPattern = item.entry.pattern
                                    scope.launch {
                                        try {
                                            val (nextState, nextJson) = withContext(Dispatchers.Default) {
                                                val nextOverlay = snapshotOverlay.deleteRule(targetPattern)
                                                val encoded = CustomRulesOverlayCodec.encode(nextOverlay)
                                                val state = ParsedCustomRulesState(
                                                    overlay = nextOverlay,
                                                    entries = nextOverlay.toEntries(),
                                                    parseError = null
                                                )
                                                state to encoded
                                            }
                                            applyRulesAndPersist(
                                                nextCustomRulesJson = nextJson,
                                                persist = { repository.setCustomRulesJson(nextJson) }
                                            )
                                            customRulesJson = nextJson
                                            parsedOverlayState = nextState
                                        } catch (e: CancellationException) {
                                            throw e
                                        } catch (e: Exception) {
                                            AppLogger.e("delete custom rule failed", e)
                                            ruleActionError = formatRuleErrorMessage(e)
                                        } finally {
                                            mutatingCustomRules = false
                                        }
                                    }
                                }
                            )
                        }
                    }

                    RulesListItem.CustomRulesFooter -> {
                        SegmentedSectionFooter(
                            addButtonLabel = stringResource(R.string.rules_action_add_custom),
                            shape = bottomCardShape,
                            onAddClick = {
                                if (mutatingCustomRules) return@SegmentedSectionFooter
                                ruleActionError = null
                                editingRule = null
                                showRuleDialog = true
                            }
                        )
                    }

                    RulesListItem.ExcludedDomainsHeader -> {
                        // 3. EXCLUDED DOMAINS GROUP
                        SegmentedSectionHeader(
                            title = stringResource(R.string.rules_group_excluded),
                            shape = topCardShape,
                            modifier = Modifier.padding(top = SnirectSpacing.large)
                        ) {
                            Text(
                                text = stringResource(R.string.rules_excluded_desc),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
                            )
                        }
                    }

                    RulesListItem.ExcludedDomainsEmpty -> {
                        SegmentedEmptyStateRow(
                            icon = Icons.Outlined.Block,
                            title = stringResource(R.string.rules_excluded_empty_title),
                            supportingText = stringResource(R.string.rules_excluded_empty_hint)
                        )
                    }

                    is RulesListItem.ExcludedDomain -> {
                        SegmentedRowContainer(showTopDivider = item.showTopDivider) {
                            ExcludedDomainRow(
                                domain = item.domain,
                                onDelete = {
                                    val nextExcludes = excludeDomains.filterNot { it == item.domain }
                                    launchRuleMutation(
                                        errorLogTag = "remove excluded domain failed",
                                        nextExcludeDomains = nextExcludes,
                                        persist = { repository.setExcludeDomains(nextExcludes) }
                                    )
                                }
                            )
                        }
                    }

                    RulesListItem.ExcludedDomainsFooter -> {
                        SegmentedSectionFooter(
                            addButtonLabel = stringResource(R.string.rules_action_add_excluded),
                            shape = bottomCardShape,
                            onAddClick = { showExcludeDialog = true }
                        )
                    }
                }
            }
        }
    }

    // Reset Upstream Confirmation Dialog
    if (showResetUpstreamDialog) {
        AlertDialog(
            onDismissRequest = { showResetUpstreamDialog = false },
            icon = {
                Icon(
                    Icons.Outlined.WarningAmber,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error
                )
            },
            title = { Text(stringResource(R.string.rules_reset_upstream_title)) },
            text = { Text(stringResource(R.string.rules_reset_upstream_msg)) },
            confirmButton = {
                TextButton(
                    onClick = {
                        showResetUpstreamDialog = false
                        resettingUpstream = true
                        upstreamError = null
                        scope.launch {
                            try {
                                SnirectClient.from(context).resetUpstreamRules()
                                repository.clearLastRuleSyncMetadata()
                                Toast.makeText(
                                    context,
                                    resources.getString(R.string.rules_upstream_reset_success),
                                    Toast.LENGTH_SHORT
                                ).show()
                            } catch (e: Exception) {
                                AppLogger.e("reset upstream rules failed", e)
                                upstreamError = e.message ?: e.toString()
                            } finally {
                                resettingUpstream = false
                            }
                        }
                    }
                ) {
                    Text(
                        text = stringResource(R.string.action_reset),
                        color = MaterialTheme.colorScheme.error
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { showResetUpstreamDialog = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }

    // Add / Edit Custom Rule Dialog
    if (showRuleDialog) {
        CustomRuleEditorDialog(
            initial = editingRule,
            onDismiss = { showRuleDialog = false },
            onSave = { entry ->
                mutatingCustomRules = true
                try {
                    val snapshotOverlay = overlay
                    val originalPattern = editingRule?.pattern
                    val (nextState, nextJson) = withContext(Dispatchers.Default) {
                        val nextOverlay = snapshotOverlay.upsertRule(originalPattern, entry)
                        val encoded = CustomRulesOverlayCodec.encode(nextOverlay)
                        val state = ParsedCustomRulesState(
                            overlay = nextOverlay,
                            entries = nextOverlay.toEntries(),
                            parseError = null
                        )
                        state to encoded
                    }
                    applyRulesAndPersist(
                        nextCustomRulesJson = nextJson,
                        persist = { repository.setCustomRulesJson(nextJson) }
                    )
                    customRulesJson = nextJson
                    parsedOverlayState = nextState
                    showRuleDialog = false
                } finally {
                    mutatingCustomRules = false
                }
            }
        )
    }

    // Add Excluded Domain Dialog
    if (showExcludeDialog) {
        AddExcludedDomainDialog(
            existingDomains = excludeDomains,
            onDismiss = { showExcludeDialog = false },
            onSave = { normalizedPattern ->
                val nextExcludes = (excludeDomains + normalizedPattern).distinct().sorted()
                applyRulesAndPersist(
                    nextExcludeDomains = nextExcludes,
                    persist = { repository.setExcludeDomains(nextExcludes) }
                )
                showExcludeDialog = false
            }
        )
    }
}

@Composable
private fun CustomRuleRow(
    entry: CustomRuleEntry,
    deleteEnabled: Boolean = true,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onEdit)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Icon(
            imageVector = Icons.AutoMirrored.Outlined.Rule,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.secondary,
            modifier = Modifier.size(22.dp)
        )
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = entry.pattern,
                style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                color = MaterialTheme.colorScheme.onSurface
            )
            if (entry.hasSniOverride) {
                val sniLabel = if (entry.isStripSni) {
                    stringResource(R.string.rules_sni_strip_badge)
                } else {
                    stringResource(R.string.rules_sni_target_summary, entry.sniTarget)
                }
                Text(
                    text = sniLabel,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }
            entry.hostTarget?.takeIf { it.isNotBlank() }?.let { host ->
                Text(
                    text = stringResource(R.string.rules_host_target_summary, host),
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
        IconButton(onClick = onDelete, enabled = deleteEnabled) {
            Icon(
                imageVector = Icons.Outlined.Delete,
                contentDescription = stringResource(R.string.action_remove),
                tint = MaterialTheme.colorScheme.error
            )
        }
    }
}

@Composable
private fun ExcludedDomainRow(domain: String, onDelete: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Icon(
            imageVector = Icons.Outlined.Block,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.secondary,
            modifier = Modifier.size(20.dp)
        )
        Text(
            text = domain,
            style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f)
        )
        IconButton(onClick = onDelete) {
            Icon(
                imageVector = Icons.Outlined.Delete,
                contentDescription = stringResource(R.string.action_remove),
                tint = MaterialTheme.colorScheme.error
            )
        }
    }
}

@Composable
private fun SegmentedSectionHeader(
    title: String,
    shape: Shape,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit = {}
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = shape,
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(shape)
        ) {
            Text(
                text = title.uppercase(),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary,
                letterSpacing = 1.2.sp,
                modifier = Modifier.padding(start = 16.dp, top = 16.dp, end = 16.dp, bottom = 8.dp)
            )
            content()
        }
    }
}

@Composable
private fun SegmentedRowContainer(showTopDivider: Boolean, content: @Composable () -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RectangleShape,
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RectangleShape)
        ) {
            if (showTopDivider) {
                HorizontalDivider(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    thickness = 1.dp
                )
            }
            content()
        }
    }
}

@Composable
private fun SegmentedEmptyStateRow(icon: ImageVector, title: String, supportingText: String) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RectangleShape,
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = SnirectSpacing.large),
            contentAlignment = Alignment.Center
        ) {
            AppEmptyState(
                icon = icon,
                title = title,
                supportingText = supportingText
            )
        }
    }
}

@Composable
private fun SegmentedSectionFooter(addButtonLabel: String, shape: Shape, onAddClick: () -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = shape,
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(shape)
        ) {
            HorizontalDivider(
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                thickness = 1.dp
            )
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 12.dp)
            ) {
                OutlinedButton(
                    onClick = onAddClick,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Outlined.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(addButtonLabel)
                }
            }
        }
    }
}

internal enum class RulesListContentType {
    UPSTREAM_GROUP,
    CUSTOM_HEADER,
    CUSTOM_RULE,
    EXCLUDED_HEADER,
    EXCLUDED_DOMAIN,
    EMPTY_STATE,
    SECTION_FOOTER
}

internal sealed interface RulesListItem {
    val key: String
    val contentType: RulesListContentType

    data object UpstreamGroup : RulesListItem {
        override val key: String = "upstream_group"
        override val contentType: RulesListContentType = RulesListContentType.UPSTREAM_GROUP
    }

    data object CustomRulesHeader : RulesListItem {
        override val key: String = "custom_header"
        override val contentType: RulesListContentType = RulesListContentType.CUSTOM_HEADER
    }

    data object CustomRulesEmpty : RulesListItem {
        override val key: String = "custom_empty"
        override val contentType: RulesListContentType = RulesListContentType.EMPTY_STATE
    }

    data class CustomRule(val entry: CustomRuleEntry, val showTopDivider: Boolean, override val key: String) :
        RulesListItem {
        override val contentType: RulesListContentType = RulesListContentType.CUSTOM_RULE
    }

    data object CustomRulesFooter : RulesListItem {
        override val key: String = "custom_footer"
        override val contentType: RulesListContentType = RulesListContentType.SECTION_FOOTER
    }

    data object ExcludedDomainsHeader : RulesListItem {
        override val key: String = "excluded_header"
        override val contentType: RulesListContentType = RulesListContentType.EXCLUDED_HEADER
    }

    data object ExcludedDomainsEmpty : RulesListItem {
        override val key: String = "excluded_empty"
        override val contentType: RulesListContentType = RulesListContentType.EMPTY_STATE
    }

    data class ExcludedDomain(val domain: String, val showTopDivider: Boolean, override val key: String) :
        RulesListItem {
        override val contentType: RulesListContentType = RulesListContentType.EXCLUDED_DOMAIN
    }

    data object ExcludedDomainsFooter : RulesListItem {
        override val key: String = "excluded_footer"
        override val contentType: RulesListContentType = RulesListContentType.SECTION_FOOTER
    }
}

internal fun buildRulesListItems(
    customEntries: List<CustomRuleEntry>,
    excludeDomains: List<String>
): List<RulesListItem> = buildList(
    capacity = 5 + maxOf(1, customEntries.size) + maxOf(1, excludeDomains.size)
) {
    add(RulesListItem.UpstreamGroup)

    add(RulesListItem.CustomRulesHeader)
    if (customEntries.isEmpty()) {
        add(RulesListItem.CustomRulesEmpty)
    } else {
        val seenPatterns = HashMap<String, Int>(customEntries.size)
        customEntries.forEachIndexed { index, entry ->
            val occurrence = seenPatterns.getOrDefault(entry.pattern, 0)
            seenPatterns[entry.pattern] = occurrence + 1
            add(
                RulesListItem.CustomRule(
                    entry = entry,
                    showTopDivider = index > 0,
                    key = "custom_rule:$occurrence:${entry.pattern}"
                )
            )
        }
    }
    add(RulesListItem.CustomRulesFooter)

    add(RulesListItem.ExcludedDomainsHeader)
    if (excludeDomains.isEmpty()) {
        add(RulesListItem.ExcludedDomainsEmpty)
    } else {
        val seenDomains = HashMap<String, Int>(excludeDomains.size)
        excludeDomains.forEachIndexed { index, domain ->
            val occurrence = seenDomains.getOrDefault(domain, 0)
            seenDomains[domain] = occurrence + 1
            add(
                RulesListItem.ExcludedDomain(
                    domain = domain,
                    showTopDivider = index > 0,
                    key = "excluded_domain:$occurrence:$domain"
                )
            )
        }
    }
    add(RulesListItem.ExcludedDomainsFooter)
}

@Composable
private fun AsyncFormDialog(
    title: String,
    confirmLabel: String,
    canConfirm: Boolean,
    errorLogTag: String,
    onDismiss: () -> Unit,
    onConfirm: suspend () -> Unit,
    scrollable: Boolean = false,
    contentSpacing: Dp = 12.dp,
    content: @Composable ColumnScope.(clearError: () -> Unit) -> Unit
) {
    val scope = rememberCoroutineScope()
    var saving by remember { mutableStateOf(false) }
    var submitError by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = { if (!saving) onDismiss() },
        title = { Text(title) },
        text = {
            Column(
                modifier = if (scrollable) Modifier.verticalScroll(rememberScrollState()) else Modifier,
                verticalArrangement = Arrangement.spacedBy(contentSpacing)
            ) {
                content { submitError = null }

                submitError?.let { err ->
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !saving && canConfirm,
                onClick = {
                    saving = true
                    submitError = null
                    scope.launch {
                        try {
                            onConfirm()
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            AppLogger.e(errorLogTag, e)
                            submitError = formatRuleErrorMessage(e)
                        } finally {
                            saving = false
                        }
                    }
                }
            ) {
                if (saving) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                }
                Text(confirmLabel)
            }
        },
        dismissButton = {
            TextButton(
                enabled = !saving,
                onClick = onDismiss
            ) {
                Text(stringResource(R.string.action_cancel))
            }
        }
    )
}

@Composable
private fun CustomRuleEditorDialog(
    initial: CustomRuleEntry?,
    onDismiss: () -> Unit,
    onSave: suspend (CustomRuleEntry) -> Unit
) {
    var pattern by remember { mutableStateOf(initial?.pattern.orEmpty()) }
    var overrideSni by remember { mutableStateOf(initial?.hasSniOverride ?: true) }
    var stripSni by remember { mutableStateOf(initial?.isStripSni ?: false) }
    var sniTarget by remember { mutableStateOf(initial?.sniTarget.orEmpty()) }
    var hostTarget by remember { mutableStateOf(initial?.hostTarget.orEmpty()) }

    val patternError = remember(pattern) {
        if (pattern.isEmpty()) null else RuleValidator.validatePattern(pattern)
    }
    val sniError = remember(overrideSni, stripSni, sniTarget) {
        if (!overrideSni || stripSni || sniTarget.isEmpty()) null else RuleValidator.validateSniTarget(sniTarget)
    }
    val hostError = remember(hostTarget) {
        if (hostTarget.isBlank()) null else RuleValidator.validateHostTarget(hostTarget)
    }

    val effectiveSniValid = !overrideSni || stripSni || (sniTarget.trim().isNotEmpty() && sniError == null)
    val hasAnyAction = overrideSni || hostTarget.isNotBlank()
    val canSave = pattern.trim().isNotEmpty() &&
        RuleValidator.validatePattern(pattern) == null &&
        effectiveSniValid &&
        hostError == null &&
        hasAnyAction

    AsyncFormDialog(
        title = stringResource(
            if (initial == null) R.string.rules_dialog_add_custom else R.string.rules_dialog_edit_custom
        ),
        confirmLabel = stringResource(R.string.action_save),
        canConfirm = canSave,
        errorLogTag = "save custom rule failed",
        onDismiss = onDismiss,
        onConfirm = {
            val entry = CustomRuleEntry(
                pattern = RuleValidator.normalizeHost(pattern),
                hasSniOverride = overrideSni,
                sniTarget = if (overrideSni && !stripSni) sniTarget.trim() else "",
                hostTarget = hostTarget.trim().takeIf { it.isNotEmpty() }
            )
            onSave(entry)
        },
        scrollable = true,
        contentSpacing = 12.dp
    ) { clearError ->
        OutlinedTextField(
            value = pattern,
            onValueChange = {
                pattern = it
                clearError()
            },
            label = { Text(stringResource(R.string.rules_label_pattern)) },
            placeholder = { Text("*.example.com") },
            isError = patternError != null,
            supportingText = {
                Text(patternError ?: stringResource(R.string.rules_pattern_hint))
            },
            singleLine = true,
            shape = RoundedCornerShape(12.dp),
            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
            modifier = Modifier.fillMaxWidth()
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = stringResource(R.string.rules_label_override_sni),
                style = MaterialTheme.typography.bodyMedium
            )
            Switch(
                checked = overrideSni,
                onCheckedChange = {
                    overrideSni = it
                    clearError()
                }
            )
        }

        if (overrideSni) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.rules_label_strip_sni),
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text(
                        text = stringResource(R.string.rules_strip_sni_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(
                    checked = stripSni,
                    onCheckedChange = {
                        stripSni = it
                        clearError()
                    }
                )
            }

            if (!stripSni) {
                OutlinedTextField(
                    value = sniTarget,
                    onValueChange = {
                        sniTarget = it
                        clearError()
                    },
                    label = { Text(stringResource(R.string.rules_label_sni_target)) },
                    placeholder = { Text("cdn.example.com") },
                    isError = sniError != null,
                    supportingText = sniError?.let { err -> { Text(err) } },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        OutlinedTextField(
            value = hostTarget,
            onValueChange = {
                hostTarget = it
                clearError()
            },
            label = { Text(stringResource(R.string.rules_label_host_target)) },
            placeholder = { Text("104.18.0.1") },
            isError = hostError != null,
            supportingText = {
                Text(hostError ?: stringResource(R.string.rules_host_target_hint))
            },
            singleLine = true,
            shape = RoundedCornerShape(12.dp),
            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
            modifier = Modifier.fillMaxWidth()
        )

        if (!hasAnyAction) {
            Text(
                text = stringResource(R.string.rules_validation_need_action),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }
    }
}

@Composable
private fun AddExcludedDomainDialog(
    existingDomains: List<String>,
    onDismiss: () -> Unit,
    onSave: suspend (String) -> Unit
) {
    var pattern by remember { mutableStateOf("") }

    val normalized = remember(pattern) { RuleValidator.normalizeHost(pattern) }
    val patternError = remember(pattern) {
        if (pattern.isEmpty()) null else RuleValidator.validatePattern(pattern)
    }
    val isDuplicate = remember(normalized, existingDomains) {
        normalized.isNotEmpty() && existingDomains.any { RuleValidator.normalizeHost(it) == normalized }
    }
    val canSave = normalized.isNotEmpty() &&
        RuleValidator.validatePattern(pattern) == null &&
        !isDuplicate

    AsyncFormDialog(
        title = stringResource(R.string.rules_dialog_add_excluded),
        confirmLabel = stringResource(R.string.action_add),
        canConfirm = canSave,
        errorLogTag = "add excluded domain failed",
        onDismiss = onDismiss,
        onConfirm = { onSave(normalized) },
        scrollable = false,
        contentSpacing = 8.dp
    ) { clearError ->
        OutlinedTextField(
            value = pattern,
            onValueChange = {
                pattern = it
                clearError()
            },
            label = { Text(stringResource(R.string.rules_label_pattern)) },
            placeholder = { Text("*.bank.example.com") },
            isError = patternError != null || isDuplicate,
            supportingText = {
                Text(
                    when {
                        patternError != null -> patternError
                        isDuplicate -> stringResource(R.string.rules_excluded_duplicate)
                        else -> stringResource(R.string.rules_pattern_hint)
                    }
                )
            },
            singleLine = true,
            shape = RoundedCornerShape(12.dp),
            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
            modifier = Modifier.fillMaxWidth()
        )
    }
}

internal suspend fun reloadAndPersistRules(
    customRulesJson: String,
    excludeDomains: List<String>,
    reload: suspend (customRulesJson: String, excludeDomains: List<String>) -> Unit,
    persist: suspend () -> Unit
) {
    reload(customRulesJson, excludeDomains)
    persist()
}

internal fun formatRuleErrorMessage(error: Throwable): String =
    error.message?.takeIf { it.isNotBlank() } ?: error.toString()

private fun formatSyncSource(rawUrl: String): String {
    val trimmed = rawUrl.trim()
    if (trimmed.isEmpty()) return ""
    return runCatching {
        val uri = URI(trimmed)
        uri.host?.takeIf { it.isNotBlank() } ?: trimmed
    }.getOrDefault(trimmed)
}
