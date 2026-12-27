package com.xihale.snirect.ui.screens

import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.add
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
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
import androidx.compose.runtime.toString
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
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
import com.xihale.snirect.util.CustomRulesOverlay
import com.xihale.snirect.util.CustomRulesOverlayCodec
import com.xihale.snirect.util.RuleValidator
import java.net.URI
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.launch

@Composable
fun RulesScreen(navController: NavController, repository: ConfigRepository) {
    val context = LocalContext.current
    val resources = LocalResources.current
    val scope = rememberCoroutineScope()

    var customRulesJson by remember { mutableStateOf("") }
    var excludeDomains by remember { mutableStateOf<List<String>>(emptyList()) }
    var ruleUpdateUrls by remember { mutableStateOf<List<String>>(emptyList()) }
    var syncMetadata by remember { mutableStateOf(RuleSyncMetadata()) }

    var syncingUpstream by remember { mutableStateOf(false) }
    var resettingUpstream by remember { mutableStateOf(false) }
    var upstreamError by remember { mutableStateOf<String?>(null) }
    var showResetUpstreamDialog by remember { mutableStateOf(false) }

    var ruleActionError by remember { mutableStateOf<String?>(null) }
    var showRuleDialog by remember { mutableStateOf(false) }
    var editingRule by remember { mutableStateOf<CustomRuleEntry?>(null) }

    var showExcludeDialog by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) { repository.customRulesJson.collect { customRulesJson = it } }
    LaunchedEffect(Unit) { repository.excludeDomains.collect { excludeDomains = it } }
    LaunchedEffect(Unit) { repository.ruleUpdateUrls.collect { ruleUpdateUrls = it } }
    LaunchedEffect(Unit) { repository.lastRuleSyncMetadata.collect { syncMetadata = it } }

    val parsedOverlayResult = remember(customRulesJson) {
        runCatching { CustomRulesOverlayCodec.parse(customRulesJson) }
    }
    val overlay = parsedOverlayResult.getOrElse { CustomRulesOverlay() }
    val customEntries = remember(overlay) { overlay.toEntries() }
    val overlayParseError = parsedOverlayResult.exceptionOrNull()?.message

    val isUpstreamBusy = syncingUpstream || resettingUpstream

    AppScreenScaffold(
        title = stringResource(R.string.rules_title),
        onBack = { navController.popBackStack() },
        backContentDescription = stringResource(R.string.action_back)
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = SnirectSpacing.marginMobile, vertical = SnirectSpacing.medium),
            verticalArrangement = Arrangement.spacedBy(SnirectSpacing.large)
        ) {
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
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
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
                                        val info = SnirectClient.from(context).syncUpstreamRules(ruleUpdateUrls)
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

            // 2. CUSTOM RULES GROUP
            SettingsGroup(title = stringResource(R.string.rules_group_custom)) {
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

                if (customEntries.isEmpty()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = SnirectSpacing.large),
                        contentAlignment = Alignment.Center
                    ) {
                        AppEmptyState(
                            icon = Icons.AutoMirrored.Outlined.Rule,
                            title = stringResource(R.string.rules_custom_empty_title),
                            supportingText = stringResource(R.string.rules_custom_empty_hint)
                        )
                    }
                } else {
                    customEntries.forEachIndexed { index, entry ->
                        if (index > 0) {
                            HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)
                        }
                        CustomRuleRow(
                            entry = entry,
                            onEdit = {
                                ruleActionError = null
                                editingRule = entry
                                showRuleDialog = true
                            },
                            onDelete = {
                                ruleActionError = null
                                scope.launch {
                                    val nextOverlay = overlay.deleteRule(entry.pattern)
                                    val nextJson = CustomRulesOverlayCodec.encode(nextOverlay)
                                    try {
                                        SnirectClient.from(context).reloadRules(
                                            customRulesJson = nextJson,
                                            excludeDomains = excludeDomains
                                        )
                                        repository.setCustomRulesJson(nextJson)
                                    } catch (e: Exception) {
                                        AppLogger.e("delete custom rule failed", e)
                                        ruleActionError = e.message ?: e.toString()
                                    }
                                }
                            }
                        )
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 12.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            ruleActionError = null
                            editingRule = null
                            showRuleDialog = true
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Outlined.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(stringResource(R.string.rules_action_add_custom))
                    }
                }
            }

            // 3. EXCLUDED DOMAINS GROUP
            SettingsGroup(title = stringResource(R.string.rules_group_excluded)) {
                Text(
                    text = stringResource(R.string.rules_excluded_desc),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
                )

                if (excludeDomains.isEmpty()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = SnirectSpacing.large),
                        contentAlignment = Alignment.Center
                    ) {
                        AppEmptyState(
                            icon = Icons.Outlined.Block,
                            title = stringResource(R.string.rules_excluded_empty_title),
                            supportingText = stringResource(R.string.rules_excluded_empty_hint)
                        )
                    }
                } else {
                    excludeDomains.forEachIndexed { index, domain ->
                        if (index > 0) {
                            HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)
                        }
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
                            IconButton(
                                onClick = {
                                    ruleActionError = null
                                    val nextExcludes = excludeDomains.filterNot { it == domain }
                                    scope.launch {
                                        try {
                                            SnirectClient.from(context).reloadRules(
                                                customRulesJson = customRulesJson,
                                                excludeDomains = nextExcludes
                                            )
                                            repository.setExcludeDomains(nextExcludes)
                                        } catch (e: Exception) {
                                            AppLogger.e("remove excluded domain failed", e)
                                            ruleActionError = e.message ?: e.toString()
                                        }
                                    }
                                }
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Delete,
                                    contentDescription = stringResource(R.string.action_remove),
                                    tint = MaterialTheme.colorScheme.error
                                )
                            }
                        }
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 12.dp)
                ) {
                    OutlinedButton(
                        onClick = { showExcludeDialog = true },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Outlined.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(stringResource(R.string.rules_action_add_excluded))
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
                val nextOverlay = overlay.upsertRule(editingRule?.pattern, entry)
                val nextJson = CustomRulesOverlayCodec.encode(nextOverlay)
                SnirectClient.from(context).reloadRules(
                    customRulesJson = nextJson,
                    excludeDomains = excludeDomains
                )
                repository.setCustomRulesJson(nextJson)
                showRuleDialog = false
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
                SnirectClient.from(context).reloadRules(
                    customRulesJson = customRulesJson,
                    excludeDomains = nextExcludes
                )
                repository.setExcludeDomains(nextExcludes)
                showExcludeDialog = false
            }
        )
    }
}

@Composable
private fun CustomRuleRow(entry: CustomRuleEntry, onEdit: () -> Unit, onDelete: () -> Unit) {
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
private fun CustomRuleEditorDialog(
    initial: CustomRuleEntry?,
    onDismiss: () -> Unit,
    onSave: suspend (CustomRuleEntry) -> Unit
) {
    val scope = rememberCoroutineScope()
    var pattern by remember { mutableStateOf(initial?.pattern.orEmpty()) }
    var overrideSni by remember { mutableStateOf(initial?.hasSniOverride ?: true) }
    var stripSni by remember { mutableStateOf(initial?.isStripSni ?: false) }
    var sniTarget by remember { mutableStateOf(initial?.sniTarget.orEmpty()) }
    var hostTarget by remember { mutableStateOf(initial?.hostTarget.orEmpty()) }
    var saving by remember { mutableStateOf(false) }
    var submitError by remember { mutableStateOf<String?>(null) }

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
    val canSave = !saving &&
        pattern.trim().isNotEmpty() &&
        RuleValidator.validatePattern(pattern) == null &&
        effectiveSniValid &&
        hostError == null &&
        hasAnyAction

    AlertDialog(
        onDismissRequest = { if (!saving) onDismiss() },
        title = {
            Text(
                stringResource(
                    if (initial == null) R.string.rules_dialog_add_custom else R.string.rules_dialog_edit_custom
                )
            )
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                OutlinedTextField(
                    value = pattern,
                    onValueChange = {
                        pattern = it
                        submitError = null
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
                            submitError = null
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
                                submitError = null
                            }
                        )
                    }

                    if (!stripSni) {
                        OutlinedTextField(
                            value = sniTarget,
                            onValueChange = {
                                sniTarget = it
                                submitError = null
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
                        submitError = null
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
                enabled = canSave,
                onClick = {
                    val entry = CustomRuleEntry(
                        pattern = RuleValidator.normalizeHost(pattern),
                        hasSniOverride = overrideSni,
                        sniTarget = if (overrideSni && !stripSni) sniTarget.trim() else "",
                        hostTarget = hostTarget.trim().takeIf { it.isNotEmpty() }
                    )
                    saving = true
                    submitError = null
                    scope.launch {
                        try {
                            onSave(entry)
                        } catch (e: Exception) {
                            AppLogger.e("save custom rule failed", e)
                            submitError = e.message ?: e.toString()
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
                Text(stringResource(R.string.action_save))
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
private fun AddExcludedDomainDialog(
    existingDomains: List<String>,
    onDismiss: () -> Unit,
    onSave: suspend (String) -> Unit
) {
    val scope = rememberCoroutineScope()
    var pattern by remember { mutableStateOf("") }
    var saving by remember { mutableStateOf(false) }
    var submitError by remember { mutableStateOf<String?>(null) }

    val normalized = remember(pattern) { RuleValidator.normalizeHost(pattern) }
    val patternError = remember(pattern) {
        if (pattern.isEmpty()) null else RuleValidator.validatePattern(pattern)
    }
    val isDuplicate = remember(normalized, existingDomains) {
        normalized.isNotEmpty() && existingDomains.any { RuleValidator.normalizeHost(it) == normalized }
    }
    val canSave = !saving &&
        normalized.isNotEmpty() &&
        RuleValidator.validatePattern(pattern) == null &&
        !isDuplicate

    AlertDialog(
        onDismissRequest = { if (!saving) onDismiss() },
        title = { Text(stringResource(R.string.rules_dialog_add_excluded)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = pattern,
                    onValueChange = {
                        pattern = it
                        submitError = null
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
                enabled = canSave,
                onClick = {
                    saving = true
                    submitError = null
                    scope.launch {
                        try {
                            onSave(normalized)
                        } catch (e: Exception) {
                            AppLogger.e("add excluded domain failed", e)
                            submitError = e.message ?: e.toString()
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
                Text(stringResource(R.string.action_add))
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

private fun formatSyncSource(rawUrl: String): String {
    val trimmed = rawUrl.trim()
    if (trimmed.isEmpty()) return ""
    return runCatching {
        val uri = URI(trimmed)
        uri.host?.takeIf { it.isNotBlank() } ?: trimmed
    }.getOrDefault(trimmed)
}
