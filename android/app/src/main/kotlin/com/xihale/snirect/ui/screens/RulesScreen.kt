package com.xihale.snirect.ui.screens

import android.content.Context
import android.content.res.Resources
import android.net.Uri
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.CloudSync
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import com.xihale.snirect.R
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.data.repository.RulesSyncMetadata
import com.xihale.snirect.data.repository.SettingsBackupCodec
import com.xihale.snirect.ktlib.SnirectClient
import com.xihale.snirect.ui.components.AppScreenScaffold
import com.xihale.snirect.ui.components.SettingsGroup
import com.xihale.snirect.ui.theme.SnirectSpacing
import com.xihale.snirect.util.AppLogger
import com.xihale.snirect.util.SettingsValidator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.text.NumberFormat
import java.util.Locale

private const val CUSTOM_RULES_JSON_FILE = "custom_rules.json"
private const val CUSTOM_RULES_TOML_FILE = "custom_rules.toml"

@Composable
fun RulesScreen(
    navController: NavController,
    repository: ConfigRepository,
) {
    val context = LocalContext.current
    val resources = LocalResources.current
    val scope = rememberCoroutineScope()

    var customRulesPath by remember { mutableStateOf("") }
    var customRulesJson by remember { mutableStateOf("") }
    var excludeDomains by remember { mutableStateOf<List<String>>(emptyList()) }
    var ruleUpdateUrls by remember { mutableStateOf<List<String>>(emptyList()) }
    var syncMetadata by remember { mutableStateOf(RulesSyncMetadata()) }

    LaunchedEffect(Unit) { repository.customRulesPath.collect { customRulesPath = it } }
    LaunchedEffect(Unit) { repository.customRulesJson.collect { customRulesJson = it } }
    LaunchedEffect(Unit) { repository.excludeDomains.collect { excludeDomains = it } }
    LaunchedEffect(Unit) { repository.ruleUpdateUrls.collect { ruleUpdateUrls = it } }
    LaunchedEffect(Unit) { repository.rulesSyncMetadata.collect { syncMetadata = it } }

    var syncing by remember { mutableStateOf(false) }
    var resetting by remember { mutableStateOf(false) }
    var applyingRules by remember { mutableStateOf(false) }

    var upstreamError by remember { mutableStateOf<String?>(null) }
    var excludeError by remember { mutableStateOf<String?>(null) }
    var overlayError by remember { mutableStateOf<String?>(null) }

    var showResetConfirmDialog by remember { mutableStateOf(false) }
    var showMirrorUrlsDialog by remember { mutableStateOf(false) }
    var mirrorUrlsDraft by remember { mutableStateOf("") }
    var mirrorUrlsError by remember { mutableStateOf<String?>(null) }

    var showAddDomainDialog by remember { mutableStateOf(false) }
    var domainDraft by remember { mutableStateOf("") }
    var domainDialogError by remember { mutableStateOf<String?>(null) }

    var showInlineJsonDialog by remember { mutableStateOf(false) }
    var inlineJsonDraft by remember { mutableStateOf("") }
    var inlineJsonError by remember { mutableStateOf<String?>(null) }

    val numberFormat = remember { NumberFormat.getIntegerInstance(Locale.getDefault()) }

    val importOverlayLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        overlayError = null
        applyingRules = true
        scope.launch {
            var stagingFile: File? = null
            try {
                val (bytes, displayName) = withContext(Dispatchers.IO) {
                    readBoundedOverlayBytes(context, uri, SettingsBackupCodec.MAX_BACKUP_BYTES)
                }
                val isToml = displayName.lowercase(Locale.ROOT).endsWith(".toml")
                val targetName = if (isToml) CUSTOM_RULES_TOML_FILE else CUSTOM_RULES_JSON_FILE
                val stagingName = if (isToml) "custom_rules_staging.toml" else "custom_rules_staging.json"
                val staged = File(context.filesDir, stagingName)
                stagingFile = staged

                withContext(Dispatchers.IO) {
                    staged.writeBytes(bytes)
                }

                val client = SnirectClient.from(context)
                // Validate and hot-reload against the staged file first so a broken
                // overlay leaves the previously active file and ruleset intact.
                client.reloadRules(
                    customRulesPath = staged.name,
                    customRulesJson = customRulesJson,
                    excludeDomains = excludeDomains,
                )

                val targetFile = File(context.filesDir, targetName)
                withContext(Dispatchers.IO) {
                    if (targetFile.exists()) targetFile.delete()
                    if (!staged.renameTo(targetFile)) {
                        targetFile.writeBytes(bytes)
                        staged.delete()
                    }
                    // Clean up the alternate extension file if user switched JSON <-> TOML.
                    val alternateName = if (isToml) CUSTOM_RULES_JSON_FILE else CUSTOM_RULES_TOML_FILE
                    val alternateFile = File(context.filesDir, alternateName)
                    if (alternateFile.exists()) alternateFile.delete()
                }
                stagingFile = null

                client.reloadRules(
                    customRulesPath = targetName,
                    customRulesJson = customRulesJson,
                    excludeDomains = excludeDomains,
                )
                repository.setCustomRulesPath(targetName)
                Toast.makeText(
                    context,
                    resources.getString(R.string.rules_reloaded_toast),
                    Toast.LENGTH_SHORT
                ).show()
            } catch (e: Exception) {
                AppLogger.e("custom rule overlay import failed", e)
                withContext(Dispatchers.IO) {
                    stagingFile?.delete()
                }
                overlayError = e.message ?: resources.getString(R.string.rules_overlay_read_failed)
            } finally {
                applyingRules = false
            }
        }
    }

    fun syncUpstream() {
        if (syncing || resetting) return
        upstreamError = null
        syncing = true
        scope.launch {
            try {
                val client = SnirectClient.from(context)
                val result = client.syncUpstreamRules(ruleUpdateUrls)
                repository.setRulesSyncMetadata(
                    syncedAtMs = System.currentTimeMillis(),
                    sourceUrl = result.sourceUrl,
                    hostsCount = result.hostsCount,
                    alterCount = result.alterCount,
                )
                Toast.makeText(
                    context,
                    resources.getString(
                        R.string.rules_sync_success,
                        numberFormat.format(result.hostsCount),
                        numberFormat.format(result.alterCount),
                    ),
                    Toast.LENGTH_SHORT
                ).show()
            } catch (e: Exception) {
                AppLogger.e("upstream rule sync failed", e)
                upstreamError = e.message ?: e.toString()
            } finally {
                syncing = false
            }
        }
    }

    fun resetUpstream() {
        if (syncing || resetting) return
        upstreamError = null
        resetting = true
        scope.launch {
            try {
                SnirectClient.from(context).resetUpstreamRules()
                repository.clearRulesSyncMetadata()
                Toast.makeText(
                    context,
                    resources.getString(R.string.rules_reset_success),
                    Toast.LENGTH_SHORT
                ).show()
            } catch (e: Exception) {
                AppLogger.e("upstream rule reset failed", e)
                upstreamError = e.message ?: e.toString()
            } finally {
                resetting = false
            }
        }
    }

    fun removeExcludedDomain(domain: String) {
        if (applyingRules) return
        excludeError = null
        applyingRules = true
        val updated = excludeDomains.filterNot { it == domain }
        scope.launch {
            try {
                SnirectClient.from(context).reloadRules(
                    customRulesPath = customRulesPath,
                    customRulesJson = customRulesJson,
                    excludeDomains = updated,
                )
                repository.setExcludeDomains(updated)
            } catch (e: Exception) {
                AppLogger.e("failed to remove excluded domain", e)
                excludeError = e.message ?: e.toString()
            } finally {
                applyingRules = false
            }
        }
    }

    fun clearCustomOverlay() {
        if (applyingRules) return
        overlayError = null
        applyingRules = true
        val previousPath = customRulesPath
        scope.launch {
            try {
                SnirectClient.from(context).reloadRules(
                    customRulesPath = "",
                    customRulesJson = "",
                    excludeDomains = excludeDomains,
                )
                repository.setCustomRulesPath("")
                repository.setCustomRulesJson("")
                if (previousPath.isNotBlank()) {
                    withContext(Dispatchers.IO) {
                        val file = File(context.filesDir, previousPath)
                        if (file.exists()) file.delete()
                    }
                }
                Toast.makeText(
                    context,
                    resources.getString(R.string.rules_reloaded_toast),
                    Toast.LENGTH_SHORT
                ).show()
            } catch (e: Exception) {
                AppLogger.e("failed to clear custom overlay", e)
                overlayError = e.message ?: e.toString()
            } finally {
                applyingRules = false
            }
        }
    }

    AppScreenScaffold(
        title = stringResource(R.string.rules_title),
        onBack = { navController.popBackStack() },
        backContentDescription = stringResource(R.string.action_back),
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = SnirectSpacing.marginMobile, vertical = SnirectSpacing.medium),
            verticalArrangement = Arrangement.spacedBy(SnirectSpacing.large),
        ) {
            // 1. UPSTREAM RULES CARD
            SettingsGroup(title = stringResource(R.string.rules_group_upstream)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.Top,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.CloudSync,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier
                                .padding(top = 2.dp)
                                .size(24.dp),
                        )
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(2.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.rules_upstream_title),
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            val statusText = if (syncMetadata.hasSynced) {
                                stringResource(
                                    R.string.rules_upstream_synced_summary,
                                    formatRelativeSyncTime(resources, syncMetadata.syncedAtMs),
                                    numberFormat.format(syncMetadata.hostsCount),
                                    numberFormat.format(syncMetadata.alterCount),
                                )
                            } else {
                                stringResource(R.string.rules_upstream_builtin_only)
                            }
                            Text(
                                text = statusText,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            if (syncMetadata.hasSynced && syncMetadata.sourceUrl.isNotBlank()) {
                                Text(
                                    text = syncMetadata.sourceUrl,
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }

                    if (upstreamError != null) {
                        Text(
                            text = upstreamError!!,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }

                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { syncUpstream() },
                            enabled = !syncing && !resetting,
                            shape = CircleShape,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            if (syncing) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(18.dp),
                                    strokeWidth = 2.dp,
                                    color = MaterialTheme.colorScheme.onPrimary,
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(stringResource(R.string.rules_syncing))
                            } else {
                                Icon(
                                    imageVector = Icons.Outlined.Refresh,
                                    contentDescription = null,
                                    modifier = Modifier.size(20.dp),
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(stringResource(R.string.rules_sync_now))
                            }
                        }

                        OutlinedButton(
                            onClick = { showResetConfirmDialog = true },
                            enabled = !syncing && !resetting,
                            shape = CircleShape,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = if (resetting) {
                                    stringResource(R.string.rules_resetting)
                                } else {
                                    stringResource(R.string.rules_reset_builtin)
                                }
                            )
                        }
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            mirrorUrlsDraft = ruleUpdateUrls.joinToString("\n")
                            mirrorUrlsError = null
                            showMirrorUrlsDialog = true
                        }
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.rules_mirror_urls_title),
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = if (ruleUpdateUrls.isEmpty()) {
                                stringResource(R.string.rules_mirror_urls_default)
                            } else {
                                pluralStringResource(
                                    R.plurals.rules_mirror_urls_custom,
                                    ruleUpdateUrls.size,
                                    ruleUpdateUrls.size,
                                )
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            // 2. EXCLUDED DOMAINS CARD
            SettingsGroup(title = stringResource(R.string.rules_group_excluded)) {
                excludeDomains.forEachIndexed { index, domain ->
                    if (index > 0) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 16.dp, end = 8.dp, top = 4.dp, bottom = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = domain,
                            style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        IconButton(
                            enabled = !applyingRules,
                            onClick = { removeExcludedDomain(domain) },
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.Close,
                                contentDescription = stringResource(R.string.rules_remove_domain_cd, domain),
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    }
                }

                if (excludeDomains.isNotEmpty()) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)
                }

                if (excludeError != null) {
                    Text(
                        text = excludeError!!,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                    )
                }

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !applyingRules) {
                            domainDraft = ""
                            domainDialogError = null
                            showAddDomainDialog = true
                        }
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Add,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp),
                    )
                    Text(
                        text = stringResource(R.string.rules_add_excluded_domain),
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            }

            // 3. CUSTOM RULE OVERLAY CARD
            SettingsGroup(title = stringResource(R.string.rules_group_custom_overlay)) {
                val hasFile = customRulesPath.isNotBlank()
                val hasInline = customRulesJson.isNotBlank()
                val hasOverlay = hasFile || hasInline

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.Top,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Description,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier
                                .padding(top = 2.dp)
                                .size(24.dp),
                        )
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(2.dp),
                        ) {
                            val overlayTitle = when {
                                hasFile && hasInline -> stringResource(R.string.rules_file_and_inline_title, customRulesPath)
                                hasFile -> customRulesPath
                                hasInline -> stringResource(R.string.rules_inline_json_active_title)
                                else -> stringResource(R.string.rules_no_custom_overlay)
                            }
                            Text(
                                text = overlayTitle,
                                style = if (hasFile) {
                                    MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace)
                                } else {
                                    MaterialTheme.typography.titleMedium
                                },
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = if (hasOverlay) {
                                    stringResource(R.string.rules_overlay_active_status)
                                } else {
                                    stringResource(R.string.rules_overlay_empty_desc)
                                },
                                style = MaterialTheme.typography.bodyMedium,
                                color = if (hasOverlay) {
                                    MaterialTheme.colorScheme.secondary
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                            )
                        }
                        if (hasOverlay) {
                            IconButton(
                                enabled = !applyingRules,
                                onClick = { clearCustomOverlay() },
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Delete,
                                    contentDescription = stringResource(R.string.rules_clear_overlay_cd),
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(20.dp),
                                )
                            }
                        }
                    }

                    if (overlayError != null) {
                        Text(
                            text = overlayError!!,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        OutlinedButton(
                            onClick = {
                                importOverlayLauncher.launch(
                                    arrayOf("application/json", "text/plain", "application/toml", "*/*")
                                )
                            },
                            enabled = !applyingRules,
                            shape = CircleShape,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(
                                text = stringResource(R.string.rules_import_file),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }

                        OutlinedButton(
                            onClick = {
                                inlineJsonDraft = customRulesJson
                                inlineJsonError = null
                                showInlineJsonDialog = true
                            },
                            enabled = !applyingRules,
                            shape = CircleShape,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(
                                text = stringResource(R.string.rules_edit_inline_json),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
            }
        }
    }

    // Confirm Reset to Built-in Dialog
    if (showResetConfirmDialog) {
        AlertDialog(
            onDismissRequest = { showResetConfirmDialog = false },
            title = { Text(stringResource(R.string.rules_reset_confirm_title)) },
            text = { Text(stringResource(R.string.rules_reset_confirm_msg)) },
            confirmButton = {
                TextButton(
                    onClick = {
                        showResetConfirmDialog = false
                        resetUpstream()
                    }
                ) {
                    Text(stringResource(R.string.action_reset))
                }
            },
            dismissButton = {
                TextButton(onClick = { showResetConfirmDialog = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            },
        )
    }

    // Mirror URLs Dialog
    if (showMirrorUrlsDialog) {
        AlertDialog(
            onDismissRequest = { showMirrorUrlsDialog = false },
            title = { Text(stringResource(R.string.rules_mirror_urls_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = stringResource(R.string.rules_mirror_urls_dialog_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = mirrorUrlsDraft,
                        onValueChange = {
                            mirrorUrlsDraft = it
                            mirrorUrlsError = null
                        },
                        isError = mirrorUrlsError != null,
                        supportingText = mirrorUrlsError?.let { err -> { Text(err) } },
                        minLines = 3,
                        maxLines = 6,
                        shape = RoundedCornerShape(12.dp),
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val lines = mirrorUrlsDraft.lines().map { it.trim() }.filter { it.isNotEmpty() }
                        val validated = mutableListOf<String>()
                        var err: String? = null
                        for (line in lines) {
                            when (val res = SettingsValidator.validateRuleUpdateUrl(line, validated)) {
                                is SettingsValidator.RuleUpdateUrlValidationResult.Valid -> validated.add(res.normalized)
                                SettingsValidator.RuleUpdateUrlValidationResult.Duplicate -> {
                                    err = resources.getString(R.string.rules_mirror_urls_duplicate, line)
                                    break
                                }
                                SettingsValidator.RuleUpdateUrlValidationResult.Blank,
                                SettingsValidator.RuleUpdateUrlValidationResult.InvalidFormat -> {
                                    err = resources.getString(R.string.rules_mirror_urls_invalid, line)
                                    break
                                }
                            }
                        }
                        if (err != null) {
                            mirrorUrlsError = err
                            return@TextButton
                        }
                        showMirrorUrlsDialog = false
                        scope.launch { repository.setRuleUpdateUrls(validated) }
                    }
                ) {
                    Text(stringResource(R.string.action_save))
                }
            },
            dismissButton = {
                TextButton(onClick = { showMirrorUrlsDialog = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            },
        )
    }

    // Add Excluded Domain Dialog
    if (showAddDomainDialog) {
        val validation = SettingsValidator.validateExcludeDomainPattern(domainDraft, excludeDomains)
        AlertDialog(
            onDismissRequest = { if (!applyingRules) showAddDomainDialog = false },
            title = { Text(stringResource(R.string.rules_add_excluded_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = domainDraft,
                        onValueChange = {
                            domainDraft = it
                            domainDialogError = null
                        },
                        label = { Text(stringResource(R.string.rules_add_excluded_label)) },
                        placeholder = { Text(stringResource(R.string.rules_add_excluded_placeholder)) },
                        singleLine = true,
                        isError = domainDialogError != null ||
                            (domainDraft.isNotBlank() && validation !is SettingsValidator.ExcludeDomainValidationResult.Valid),
                        supportingText = {
                            val msg = domainDialogError ?: when {
                                domainDraft.isBlank() -> stringResource(R.string.rules_add_excluded_hint)
                                validation is SettingsValidator.ExcludeDomainValidationResult.Duplicate ->
                                    stringResource(R.string.rules_excluded_duplicate)
                                validation is SettingsValidator.ExcludeDomainValidationResult.InvalidFormat ->
                                    stringResource(R.string.rules_excluded_invalid)
                                else -> stringResource(R.string.rules_add_excluded_hint)
                            }
                            Text(msg)
                        },
                        shape = RoundedCornerShape(12.dp),
                        textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !applyingRules && validation is SettingsValidator.ExcludeDomainValidationResult.Valid,
                    onClick = {
                        val pattern = (validation as? SettingsValidator.ExcludeDomainValidationResult.Valid)?.normalized
                            ?: return@TextButton
                        val updated = excludeDomains + pattern
                        applyingRules = true
                        domainDialogError = null
                        scope.launch {
                            try {
                                SnirectClient.from(context).reloadRules(
                                    customRulesPath = customRulesPath,
                                    customRulesJson = customRulesJson,
                                    excludeDomains = updated,
                                )
                                repository.setExcludeDomains(updated)
                                showAddDomainDialog = false
                                Toast.makeText(
                                    context,
                                    resources.getString(R.string.rules_reloaded_toast),
                                    Toast.LENGTH_SHORT
                                ).show()
                            } catch (e: Exception) {
                                AppLogger.e("failed to add excluded domain", e)
                                domainDialogError = e.message ?: e.toString()
                            } finally {
                                applyingRules = false
                            }
                        }
                    }
                ) {
                    Text(stringResource(R.string.action_save))
                }
            },
            dismissButton = {
                TextButton(
                    enabled = !applyingRules,
                    onClick = { showAddDomainDialog = false }
                ) {
                    Text(stringResource(R.string.action_cancel))
                }
            },
        )
    }

    // Edit Inline JSON Dialog
    if (showInlineJsonDialog) {
        AlertDialog(
            onDismissRequest = { if (!applyingRules) showInlineJsonDialog = false },
            title = { Text(stringResource(R.string.rules_inline_json_dialog_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = stringResource(R.string.rules_inline_json_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = inlineJsonDraft,
                        onValueChange = {
                            inlineJsonDraft = it
                            inlineJsonError = null
                        },
                        placeholder = {
                            Text(
                                text = stringResource(R.string.rules_inline_json_placeholder),
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                            )
                        },
                        isError = inlineJsonError != null,
                        supportingText = inlineJsonError?.let { err -> { Text(err) } },
                        minLines = 5,
                        maxLines = 10,
                        shape = RoundedCornerShape(12.dp),
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !applyingRules,
                    onClick = {
                        val trimmed = inlineJsonDraft.trim()
                        if (trimmed.toByteArray(Charsets.UTF_8).size > SettingsBackupCodec.MAX_BACKUP_BYTES) {
                            inlineJsonError = resources.getString(R.string.rules_overlay_file_too_large)
                            return@TextButton
                        }
                        applyingRules = true
                        inlineJsonError = null
                        scope.launch {
                            try {
                                SnirectClient.from(context).reloadRules(
                                    customRulesPath = customRulesPath,
                                    customRulesJson = trimmed,
                                    excludeDomains = excludeDomains,
                                )
                                repository.setCustomRulesJson(trimmed)
                                showInlineJsonDialog = false
                                Toast.makeText(
                                    context,
                                    resources.getString(R.string.rules_reloaded_toast),
                                    Toast.LENGTH_SHORT
                                ).show()
                            } catch (e: Exception) {
                                AppLogger.e("inline custom rules JSON validation failed", e)
                                inlineJsonError = e.message ?: e.toString()
                            } finally {
                                applyingRules = false
                            }
                        }
                    }
                ) {
                    Text(stringResource(R.string.action_save))
                }
            },
            dismissButton = {
                TextButton(
                    enabled = !applyingRules,
                    onClick = { showInlineJsonDialog = false }
                ) {
                    Text(stringResource(R.string.action_cancel))
                }
            },
        )
    }
}

private fun formatRelativeSyncTime(resources: Resources, syncedAtMs: Long): String {
    val elapsedMs = (System.currentTimeMillis() - syncedAtMs).coerceAtLeast(0L)
    val minutes = elapsedMs / 60_000L
    val hours = minutes / 60L
    val days = hours / 24L
    return when {
        minutes < 1L -> resources.getString(R.string.rules_time_just_now)
        hours < 1L -> resources.getString(R.string.rules_time_minutes_ago, minutes.toInt())
        days < 1L -> resources.getString(R.string.rules_time_hours_ago, hours.toInt())
        else -> resources.getString(R.string.rules_time_days_ago, days.toInt())
    }
}

private fun readBoundedOverlayBytes(
    context: Context,
    uri: Uri,
    maxBytes: Int,
): Pair<ByteArray, String> {
    val displayName = resolveDocumentDisplayName(context, uri)
    val input = context.contentResolver.openInputStream(uri)
        ?: throw IllegalStateException(context.getString(R.string.rules_overlay_read_failed))
    val bytes = input.use { stream ->
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val read = stream.read(buffer)
            if (read <= 0) break
            total += read
            if (total > maxBytes) {
                throw IllegalArgumentException(context.getString(R.string.rules_overlay_file_too_large))
            }
            out.write(buffer, 0, read)
        }
        out.toByteArray()
    }
    return bytes to displayName
}

private fun resolveDocumentDisplayName(context: Context, uri: Uri): String {
    context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
        if (cursor.moveToFirst()) {
            val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0) {
                val name = cursor.getString(idx)
                if (!name.isNullOrBlank()) return name
            }
        }
    }
    return uri.lastPathSegment ?: CUSTOM_RULES_JSON_FILE
}
