package com.xihale.snirect.ui.screens

import android.content.Context
import android.content.res.Resources
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.OpenInNew
import androidx.compose.material.icons.automirrored.outlined.Rule
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Bolt
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.Code
import androidx.compose.material.icons.outlined.Compress
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.FilterAlt
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Lan
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.NetworkCheck
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material.icons.outlined.RestartAlt
import androidx.compose.material.icons.outlined.Route
import androidx.compose.material.icons.outlined.Router
import androidx.compose.material.icons.outlined.Schedule
import androidx.compose.material.icons.outlined.SettingsEthernet
import androidx.compose.material.icons.outlined.SystemUpdate
import androidx.compose.material.icons.outlined.Update
import androidx.compose.material.icons.outlined.UploadFile
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.toString
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.navigation.NavController
import com.xihale.snirect.BuildConfig
import com.xihale.snirect.R
import com.xihale.snirect.data.repository.BackupImportOptions
import com.xihale.snirect.data.repository.BackupPreview
import com.xihale.snirect.data.repository.BackupValidationError
import com.xihale.snirect.data.repository.BackupValidationException
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.data.repository.SettingsBackupCodec
import com.xihale.snirect.ktlib.AppUpdate
import com.xihale.snirect.ktlib.SnirectClient
import com.xihale.snirect.ui.components.AppScreenScaffold
import com.xihale.snirect.ui.components.InlineWarningBanner
import com.xihale.snirect.ui.components.PendingVpnRestartBanner
import com.xihale.snirect.ui.components.SOURCE_URL
import com.xihale.snirect.ui.components.SettingsGroup
import com.xihale.snirect.ui.components.SettingsOptionRow
import com.xihale.snirect.ui.components.SettingsTile
import com.xihale.snirect.ui.components.UpdateCheckDialogs
import com.xihale.snirect.ui.components.checkForUpdate
import com.xihale.snirect.ui.components.openInBrowser
import com.xihale.snirect.ui.theme.SnirectSpacing
import com.xihale.snirect.util.AppLogger
import com.xihale.snirect.util.CustomRulesOverlayCodec
import com.xihale.snirect.util.SettingsValidator
import java.io.ByteArrayOutputStream
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal enum class BackupOperationState {
    Idle,
    Exporting,
    ReadingImport,
    Restoring,
    Resetting
}

@Composable
fun SettingsScreen(navController: NavController, repository: ConfigRepository) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val resources = LocalResources.current

    var mtu by remember { mutableStateOf("1500") }
    var runMode by remember { mutableStateOf(ConfigRepository.MODE_VPN) }
    var proxyHost by remember { mutableStateOf(ConfigRepository.DEFAULT_PROXY_HOST) }
    var proxyPort by remember { mutableStateOf(ConfigRepository.DEFAULT_PROXY_PORT.toString()) }
    var ipv6Mode by remember { mutableIntStateOf(ConfigRepository.IPV6_MODE_EXCLUDE_V6) }
    var logLevel by remember { mutableStateOf("info") }
    var activateOnStartup by remember { mutableStateOf(true) }
    var activateOnBoot by remember { mutableStateOf(false) }
    var language by remember { mutableStateOf(ConfigRepository.LANGUAGE_SYSTEM) }
    var filterMode by remember { mutableIntStateOf(ConfigRepository.FILTER_MODE_NONE) }
    var whitelistPackages by remember { mutableStateOf(setOf<String>()) }
    var autoExcludedPackages by remember { mutableStateOf(setOf<String>()) }
    var bypassLan by remember { mutableStateOf(true) }
    var nameservers by remember { mutableStateOf<List<String>>(emptyList()) }
    var customRulesJson by remember { mutableStateOf("") }
    var excludeDomains by remember { mutableStateOf<List<String>>(emptyList()) }
    var autoUpdateCheck by remember { mutableStateOf(true) }
    var updateCheckInterval by remember { mutableIntStateOf(ConfigRepository.UPDATE_INTERVAL_DAILY) }
    var checkingUpdate by remember { mutableStateOf(false) }
    var updateResult by remember { mutableStateOf<AppUpdate?>(null) }
    var updateError by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) { repository.mtu.collect { mtu = it.toString() } }
    LaunchedEffect(Unit) { repository.runMode.collect { runMode = it } }
    LaunchedEffect(Unit) { repository.proxyHost.collect { proxyHost = it } }
    LaunchedEffect(Unit) { repository.proxyPort.collect { proxyPort = it.toString() } }
    LaunchedEffect(Unit) { repository.ipv6Mode.collect { ipv6Mode = it } }
    LaunchedEffect(Unit) { repository.logLevel.collect { logLevel = it } }
    LaunchedEffect(Unit) { repository.activateOnStartup.collect { activateOnStartup = it } }
    LaunchedEffect(Unit) { repository.activateOnBoot.collect { activateOnBoot = it } }
    LaunchedEffect(Unit) { repository.language.collect { language = it } }
    LaunchedEffect(Unit) { repository.filterMode.collect { filterMode = it } }
    LaunchedEffect(Unit) { repository.whitelistPackages.collect { whitelistPackages = it } }
    LaunchedEffect(Unit) { repository.autoExcludedPackages.collect { autoExcludedPackages = it } }
    LaunchedEffect(Unit) { repository.bypassLan.collect { bypassLan = it } }
    LaunchedEffect(Unit) { repository.nameservers.collect { nameservers = it } }
    LaunchedEffect(Unit) { repository.customRulesJson.collect { customRulesJson = it } }
    LaunchedEffect(Unit) { repository.excludeDomains.collect { excludeDomains = it } }
    LaunchedEffect(Unit) { repository.autoUpdateCheck.collect { autoUpdateCheck = it } }
    LaunchedEffect(Unit) { repository.updateCheckInterval.collect { updateCheckInterval = it } }

    var showMtuDialog by remember { mutableStateOf(false) }
    var showProxyHostDialog by remember { mutableStateOf(false) }
    var showProxyPortDialog by remember { mutableStateOf(false) }
    var showResetDialog by remember { mutableStateOf(false) }
    var pendingImportJson by remember { mutableStateOf<String?>(null) }
    var pendingImportPreview by remember { mutableStateOf<BackupPreview?>(null) }
    var importGeneralChecked by remember { mutableStateOf(true) }
    var importFiltersChecked by remember { mutableStateOf(true) }
    var importErrorMessage by remember { mutableStateOf<String?>(null) }
    var backupOpState by remember { mutableStateOf(BackupOperationState.Idle) }
    val isBackupBusy = backupOpState != BackupOperationState.Idle

    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri: Uri? ->
        if (uri == null || backupOpState != BackupOperationState.Idle) return@rememberLauncherForActivityResult
        backupOpState = BackupOperationState.Exporting
        scope.launch {
            try {
                val backupJson = repository.exportBackupJson()
                withContext(Dispatchers.IO) {
                    context.contentResolver.openOutputStream(uri, "wt")?.use { out ->
                        out.write(backupJson.toByteArray(Charsets.UTF_8))
                        out.flush()
                    } ?: throw IOException("Could not open output stream")
                }
                Toast.makeText(
                    context,
                    resources.getString(R.string.backup_export_success),
                    Toast.LENGTH_SHORT
                ).show()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                AppLogger.e("settings export failed", e)
                Toast.makeText(
                    context,
                    resources.getString(R.string.backup_export_failed),
                    Toast.LENGTH_LONG
                ).show()
            } finally {
                backupOpState = BackupOperationState.Idle
            }
        }
    }

    val importLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri == null || backupOpState != BackupOperationState.Idle) return@rememberLauncherForActivityResult
        backupOpState = BackupOperationState.ReadingImport
        scope.launch {
            try {
                val jsonText = withContext(Dispatchers.IO) {
                    readBoundedUtf8Text(context, uri, SettingsBackupCodec.MAX_BACKUP_BYTES)
                }
                val preview = repository.previewBackupJson(jsonText)
                pendingImportJson = jsonText
                pendingImportPreview = preview
                importGeneralChecked = preview.hasGeneralSettings
                importFiltersChecked = preview.hasAppFilterLists
            } catch (e: CancellationException) {
                throw e
            } catch (e: BackupValidationException) {
                AppLogger.w("settings import validation failed: ${e.message}")
                importErrorMessage = e.error.toLocalizedMessage(resources)
            } catch (e: Exception) {
                AppLogger.e("settings import read failed", e)
                importErrorMessage = resources.getString(R.string.backup_read_failed)
            } finally {
                backupOpState = BackupOperationState.Idle
            }
        }
    }

    AppScreenScaffold(
        title = stringResource(R.string.settings_title),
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
            PendingVpnRestartBanner()

            // 1. GENERAL GROUP
            SettingsGroup(title = stringResource(R.string.group_general)) {
                SettingsOptionRow(
                    icon = Icons.Outlined.Language,
                    title = stringResource(R.string.setting_language),
                    options = listOf(
                        ConfigRepository.LANGUAGE_SYSTEM to stringResource(R.string.option_lang_system),
                        "en" to stringResource(R.string.lang_en),
                        "zh" to stringResource(R.string.lang_zh)
                    ),
                    selectedKey = language,
                    onSelect = { selected ->
                        language = selected
                        scope.launch { repository.setLanguage(selected) }
                    }
                )
            }

            val isProxyMode = runMode == ConfigRepository.MODE_PROXY

            // 2. NETWORK GROUP
            SettingsGroup(title = stringResource(R.string.group_network)) {
                SettingsOptionRow(
                    icon = Icons.Outlined.Hub,
                    title = stringResource(R.string.setting_run_mode),
                    options = listOf(
                        ConfigRepository.MODE_VPN to stringResource(R.string.option_mode_vpn),
                        ConfigRepository.MODE_PROXY to stringResource(R.string.option_mode_proxy)
                    ),
                    selectedKey = runMode,
                    onSelect = { selected ->
                        runMode = selected
                        scope.launch { repository.setRunMode(selected) }
                    }
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                if (isProxyMode) {
                    SettingsTile(
                        icon = Icons.Outlined.Lan,
                        title = stringResource(R.string.setting_proxy_host),
                        subtitle = proxyHost,
                        trailing = {
                            Icon(
                                imageVector = Icons.Outlined.Edit,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        },
                        onClick = { showProxyHostDialog = true }
                    )

                    HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                    SettingsTile(
                        icon = Icons.Outlined.SettingsEthernet,
                        title = stringResource(R.string.setting_proxy_port),
                        subtitle = proxyPort,
                        trailing = {
                            Icon(
                                imageVector = Icons.Outlined.Edit,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        },
                        onClick = { showProxyPortDialog = true }
                    )
                } else {
                    SettingsOptionRow(
                        icon = Icons.Outlined.FilterAlt,
                        title = stringResource(R.string.setting_filter_mode),
                        options = listOf(
                            ConfigRepository.FILTER_MODE_NONE to stringResource(R.string.option_filter_none),
                            ConfigRepository.FILTER_MODE_WHITELIST to stringResource(R.string.option_filter_whitelist),
                            ConfigRepository.FILTER_MODE_BLACKLIST to stringResource(R.string.option_filter_blacklist)
                        ),
                        selectedKey = filterMode,
                        onSelect = { selected ->
                            filterMode = selected
                            scope.launch { repository.setFilterMode(selected) }
                        }
                    )

                    HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                    val isGlobalMode = filterMode == ConfigRepository.FILTER_MODE_NONE
                    val effectiveAllowEmpty = filterMode == ConfigRepository.FILTER_MODE_WHITELIST &&
                        (whitelistPackages - autoExcludedPackages).isEmpty()

                    SettingsTile(
                        icon = Icons.Outlined.Apps,
                        title = stringResource(R.string.setting_whitelist_apps),
                        subtitle = if (isGlobalMode) {
                            stringResource(R.string.setting_whitelist_apps_global, whitelistPackages.size)
                        } else {
                            stringResource(R.string.setting_whitelist_apps_count, whitelistPackages.size)
                        },
                        modifier = Modifier.alpha(if (isGlobalMode) 0.6f else 1f),
                        showChevron = true,
                        onClick = { navController.navigate("app_whitelist") }
                    )

                    if (effectiveAllowEmpty) {
                        InlineWarningBanner(
                            message = stringResource(R.string.filter_allow_empty_warning),
                            modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 12.dp)
                        )
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                if (isProxyMode) {
                    val ipv6Enabled = ipv6Mode == ConfigRepository.IPV6_MODE_FULL_V6
                    val toggleProxyIpv6: (Boolean) -> Unit = { enabled ->
                        val targetMode = if (enabled) {
                            ConfigRepository.IPV6_MODE_FULL_V6
                        } else {
                            ConfigRepository.IPV6_MODE_EXCLUDE_V6
                        }
                        ipv6Mode = targetMode
                        scope.launch { repository.setIpv6Mode(targetMode) }
                    }
                    SettingsTile(
                        icon = Icons.Outlined.Route,
                        title = stringResource(R.string.setting_ipv6_support),
                        subtitle = stringResource(R.string.setting_ipv6_support_desc),
                        onClick = { toggleProxyIpv6(!ipv6Enabled) },
                        trailing = {
                            Switch(
                                checked = ipv6Enabled,
                                onCheckedChange = toggleProxyIpv6
                            )
                        }
                    )
                } else {
                    SettingsOptionRow(
                        icon = Icons.Outlined.Route,
                        title = stringResource(R.string.setting_ipv6_control),
                        options = listOf(
                            ConfigRepository.IPV6_MODE_ONLY_V4 to stringResource(R.string.ipv6_only_v4),
                            ConfigRepository.IPV6_MODE_EXCLUDE_V6 to stringResource(R.string.ipv6_exclude_v6),
                            ConfigRepository.IPV6_MODE_FULL_V6 to stringResource(R.string.ipv6_full_v6)
                        ),
                        selectedKey = ipv6Mode,
                        onSelect = { selected ->
                            ipv6Mode = selected
                            scope.launch { repository.setIpv6Mode(selected) }
                        }
                    )
                }

                if (!isProxyMode) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                    val toggleBypassLan: (Boolean) -> Unit = { enabled ->
                        bypassLan = enabled
                        scope.launch { repository.setBypassLan(enabled) }
                    }
                    SettingsTile(
                        icon = Icons.Outlined.Router,
                        title = stringResource(R.string.setting_bypass_lan),
                        subtitle = stringResource(R.string.setting_bypass_lan_desc),
                        onClick = { toggleBypassLan(!bypassLan) },
                        trailing = {
                            Switch(
                                checked = bypassLan,
                                onCheckedChange = toggleBypassLan
                            )
                        }
                    )
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                val customRuleCount = remember(customRulesJson) {
                    runCatching { CustomRulesOverlayCodec.parse(customRulesJson).toEntries().size }.getOrDefault(0)
                }
                val rulesSubtitle = if (customRuleCount == 0 && excludeDomains.isEmpty()) {
                    stringResource(R.string.setting_rules_desc)
                } else {
                    stringResource(R.string.setting_rules_summary, customRuleCount, excludeDomains.size)
                }
                SettingsTile(
                    icon = Icons.AutoMirrored.Outlined.Rule,
                    title = stringResource(R.string.setting_rules),
                    subtitle = rulesSubtitle,
                    showChevron = true,
                    onClick = { navController.navigate("rules") }
                )
            }

            // 3. SECURITY & STARTUP GROUP
            SettingsGroup(title = stringResource(R.string.group_security_startup)) {
                val toggleActivateOnStartup: (Boolean) -> Unit = { enabled ->
                    activateOnStartup = enabled
                    scope.launch { repository.setActivateOnStartup(enabled) }
                }
                SettingsTile(
                    icon = Icons.Outlined.PowerSettingsNew,
                    title = stringResource(R.string.setting_active_startup),
                    subtitle = stringResource(
                        if (isProxyMode) {
                            R.string.setting_active_startup_desc_proxy
                        } else {
                            R.string.setting_active_startup_desc
                        }
                    ),
                    onClick = { toggleActivateOnStartup(!activateOnStartup) },
                    trailing = {
                        Switch(
                            checked = activateOnStartup,
                            onCheckedChange = toggleActivateOnStartup
                        )
                    }
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                val toggleActivateOnBoot: (Boolean) -> Unit = { enabled ->
                    activateOnBoot = enabled
                    scope.launch { repository.setActivateOnBoot(enabled) }
                }
                SettingsTile(
                    icon = Icons.Outlined.Bolt,
                    title = stringResource(R.string.setting_active_boot),
                    subtitle = stringResource(
                        if (isProxyMode) {
                            R.string.setting_active_boot_desc_proxy
                        } else {
                            R.string.setting_active_boot_desc
                        }
                    ),
                    onClick = { toggleActivateOnBoot(!activateOnBoot) },
                    trailing = {
                        Switch(
                            checked = activateOnBoot,
                            onCheckedChange = toggleActivateOnBoot
                        )
                    }
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                // High-risk settings live on their own screen — they are
                // rarely touched and visually loud (error colors).
                SettingsTile(
                    icon = Icons.Outlined.WarningAmber,
                    iconTint = MaterialTheme.colorScheme.error,
                    title = stringResource(R.string.risk_settings_title),
                    subtitle = stringResource(R.string.risk_settings_desc),
                    showChevron = true,
                    onClick = { navController.navigate("risk_settings") }
                )
            }

            // 4. DNS CONFIGURATION GROUP
            SettingsGroup(title = stringResource(R.string.group_dns_configuration)) {
                val dnsSummary = if (nameservers.isEmpty()) {
                    stringResource(R.string.no_custom_nameservers)
                } else {
                    nameservers.joinToString(", ")
                }

                SettingsTile(
                    icon = Icons.Outlined.Dns,
                    title = stringResource(R.string.setting_upstream_servers),
                    subtitle = dnsSummary,
                    showChevron = true,
                    onClick = { navController.navigate("dns") }
                )
            }

            // 5. TROUBLESHOOTING GROUP
            SettingsGroup(title = stringResource(R.string.group_troubleshooting)) {
                SettingsTile(
                    icon = Icons.Outlined.NetworkCheck,
                    title = stringResource(R.string.diagnostics_title),
                    subtitle = stringResource(R.string.diagnostics_subtitle),
                    showChevron = true,
                    onClick = { navController.navigate("diagnostics") }
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                SettingsOptionRow(
                    icon = Icons.Outlined.BugReport,
                    title = stringResource(R.string.setting_log_level),
                    options = listOf(
                        "debug" to "DEBUG",
                        "info" to "INFO",
                        "warn" to "WARN",
                        "error" to "ERROR"
                    ),
                    selectedKey = logLevel.lowercase(),
                    onSelect = { selected ->
                        logLevel = selected
                        scope.launch { repository.setLogLevel(selected) }
                    }
                )
            }

            // 6. ADVANCED GROUP
            SettingsGroup(title = stringResource(R.string.group_advanced)) {
                SettingsTile(
                    icon = Icons.Outlined.Compress,
                    title = stringResource(R.string.setting_mtu),
                    subtitle = if (isProxyMode) {
                        stringResource(R.string.setting_mtu_vpn_only, mtu)
                    } else {
                        "$mtu ${stringResource(R.string.label_bytes)}"
                    },
                    modifier = Modifier.alpha(if (isProxyMode) 0.5f else 1f),
                    trailing = {
                        Icon(
                            imageVector = Icons.Outlined.Edit,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    },
                    onClick = if (isProxyMode) null else ({ showMtuDialog = true })
                )
            }

            // 7. BACKUP & RESET GROUP
            SettingsGroup(title = stringResource(R.string.group_backup_reset)) {
                val isExporting = backupOpState == BackupOperationState.Exporting
                val isImporting = backupOpState == BackupOperationState.ReadingImport ||
                    backupOpState == BackupOperationState.Restoring
                val isResetting = backupOpState == BackupOperationState.Resetting

                SettingsTile(
                    icon = Icons.Outlined.UploadFile,
                    title = stringResource(R.string.setting_export_settings),
                    subtitle = if (isExporting) {
                        stringResource(R.string.backup_status_exporting)
                    } else {
                        stringResource(R.string.setting_export_settings_desc)
                    },
                    modifier = Modifier.alpha(if (isBackupBusy && !isExporting) 0.5f else 1f),
                    trailing = if (isExporting) {
                        {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                strokeWidth = 2.dp
                            )
                        }
                    } else {
                        null
                    },
                    onClick = if (isBackupBusy) {
                        null
                    } else {
                        { exportLauncher.launch(SettingsBackupCodec.DEFAULT_BACKUP_FILENAME) }
                    }
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                SettingsTile(
                    icon = Icons.Outlined.Download,
                    title = stringResource(R.string.setting_import_settings),
                    subtitle = when (backupOpState) {
                        BackupOperationState.ReadingImport -> stringResource(R.string.backup_status_reading)
                        BackupOperationState.Restoring -> stringResource(R.string.backup_status_restoring)
                        else -> stringResource(R.string.setting_import_settings_desc)
                    },
                    modifier = Modifier.alpha(if (isBackupBusy && !isImporting) 0.5f else 1f),
                    trailing = if (isImporting) {
                        {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                strokeWidth = 2.dp
                            )
                        }
                    } else {
                        null
                    },
                    onClick = if (isBackupBusy) {
                        null
                    } else {
                        { importLauncher.launch(arrayOf("application/json", "text/plain", "*/*")) }
                    }
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                SettingsTile(
                    icon = Icons.Outlined.RestartAlt,
                    iconTint = MaterialTheme.colorScheme.error,
                    title = stringResource(R.string.setting_reset_defaults),
                    subtitle = if (isResetting) {
                        stringResource(R.string.backup_status_resetting)
                    } else {
                        stringResource(R.string.setting_reset_defaults_desc)
                    },
                    modifier = Modifier.alpha(if (isBackupBusy && !isResetting) 0.5f else 1f),
                    trailing = if (isResetting) {
                        {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.error
                            )
                        }
                    } else {
                        null
                    },
                    onClick = if (isBackupBusy) {
                        null
                    } else {
                        { showResetDialog = true }
                    }
                )
            }

            // 8. ABOUT GROUP — version, source, and update checks. The
            // manual check also refreshes lastUpdateCheck, keeping the
            // next silent auto-check one full interval away.
            SettingsGroup(title = stringResource(R.string.group_about)) {
                SettingsTile(
                    icon = Icons.Outlined.Info,
                    title = stringResource(R.string.about_version),
                    subtitle = BuildConfig.VERSION_NAME
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                SettingsTile(
                    icon = Icons.Outlined.Code,
                    title = stringResource(R.string.about_source_code),
                    subtitle = SOURCE_URL.removePrefix("https://"),
                    trailing = {
                        Icon(
                            imageVector = Icons.AutoMirrored.Outlined.OpenInNew,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(20.dp)
                        )
                    },
                    onClick = { openInBrowser(context, SOURCE_URL) }
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                SettingsTile(
                    icon = Icons.Outlined.Update,
                    title = stringResource(R.string.about_check_update),
                    subtitle = if (checkingUpdate) stringResource(R.string.update_checking) else null,
                    onClick = {
                        if (!checkingUpdate) {
                            checkingUpdate = true
                            updateResult = null
                            updateError = null
                            scope.launch {
                                try {
                                    val info = checkForUpdate(context)
                                    repository.setLastUpdateCheck(System.currentTimeMillis())
                                    updateResult = info
                                } catch (e: Exception) {
                                    AppLogger.e("check update failed", e)
                                    updateError = e.message ?: e.toString()
                                } finally {
                                    checkingUpdate = false
                                }
                            }
                        }
                    }
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                val toggleAutoUpdateCheck: (Boolean) -> Unit = { enabled ->
                    autoUpdateCheck = enabled
                    scope.launch { repository.setAutoUpdateCheck(enabled) }
                }
                SettingsTile(
                    icon = Icons.Outlined.SystemUpdate,
                    title = stringResource(R.string.about_auto_check),
                    subtitle = stringResource(R.string.about_auto_check_desc),
                    onClick = { toggleAutoUpdateCheck(!autoUpdateCheck) },
                    trailing = {
                        Switch(
                            checked = autoUpdateCheck,
                            onCheckedChange = toggleAutoUpdateCheck
                        )
                    }
                )

                // Frequency only matters while auto-check is on; the group's
                // animateContentSize slides the row in/out with the toggle.
                if (autoUpdateCheck) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow, thickness = 1.dp)

                    SettingsOptionRow(
                        icon = Icons.Outlined.Schedule,
                        title = stringResource(R.string.about_check_frequency),
                        options = listOf(
                            ConfigRepository.UPDATE_INTERVAL_EVERY_LAUNCH to
                                stringResource(R.string.option_freq_every_launch),
                            ConfigRepository.UPDATE_INTERVAL_DAILY to stringResource(R.string.option_freq_daily),
                            ConfigRepository.UPDATE_INTERVAL_WEEKLY to stringResource(R.string.option_freq_weekly)
                        ),
                        selectedKey = updateCheckInterval,
                        onSelect = { selected ->
                            updateCheckInterval = selected
                            scope.launch { repository.setUpdateCheckInterval(selected) }
                        }
                    )
                }
            }
        }
    }

    UpdateCheckDialogs(
        updateResult = updateResult,
        updateError = updateError,
        onClearResult = { updateResult = null },
        onClearError = { updateError = null }
    )

    // MTU Edit Dialog
    if (showMtuDialog) {
        var tempMtu by remember { mutableStateOf(mtu) }
        val mtuValidation = SettingsValidator.validateMtu(tempMtu)
        val isMtuValid = mtuValidation is SettingsValidator.MtuValidationResult.Valid

        AlertDialog(
            onDismissRequest = { showMtuDialog = false },
            title = { Text(stringResource(R.string.setting_mtu)) },
            text = {
                OutlinedTextField(
                    value = tempMtu,
                    onValueChange = { value ->
                        if (value.all { it.isDigit() }) {
                            tempMtu = value
                        }
                    },
                    label = { Text(stringResource(R.string.label_bytes)) },
                    isError = !isMtuValid,
                    supportingText = {
                        Text(
                            text = if (isMtuValid) {
                                stringResource(R.string.mtu_helper_text)
                            } else {
                                stringResource(R.string.mtu_validation_error)
                            }
                        )
                    },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number)
                )
            },
            confirmButton = {
                Button(
                    enabled = isMtuValid,
                    onClick = {
                        if (mtuValidation is SettingsValidator.MtuValidationResult.Valid) {
                            mtu = mtuValidation.value.toString()
                            scope.launch { repository.setMtu(mtuValidation.value) }
                            showMtuDialog = false
                        }
                    }
                ) {
                    Text(stringResource(R.string.action_save))
                }
            },
            dismissButton = {
                TextButton(onClick = { showMtuDialog = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }

    // Proxy Address Edit Dialog
    if (showProxyHostDialog) {
        var tempHost by remember { mutableStateOf(proxyHost) }
        val hostValidation = SettingsValidator.validateProxyHost(tempHost)
        val isHostValid = hostValidation is SettingsValidator.ProxyHostValidationResult.Valid

        AlertDialog(
            onDismissRequest = { showProxyHostDialog = false },
            title = { Text(stringResource(R.string.setting_proxy_host)) },
            text = {
                OutlinedTextField(
                    value = tempHost,
                    onValueChange = { tempHost = it },
                    label = { Text(stringResource(R.string.setting_proxy_host)) },
                    placeholder = { Text(ConfigRepository.DEFAULT_PROXY_HOST) },
                    isError = !isHostValid,
                    supportingText = {
                        Text(
                            text = if (isHostValid) {
                                stringResource(R.string.proxy_host_helper_text)
                            } else {
                                stringResource(R.string.proxy_host_validation_error)
                            }
                        )
                    },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )
            },
            confirmButton = {
                Button(
                    enabled = isHostValid,
                    onClick = {
                        if (hostValidation is SettingsValidator.ProxyHostValidationResult.Valid) {
                            proxyHost = hostValidation.normalized
                            scope.launch { repository.setProxyHost(hostValidation.normalized) }
                            showProxyHostDialog = false
                        }
                    }
                ) {
                    Text(stringResource(R.string.action_save))
                }
            },
            dismissButton = {
                TextButton(onClick = { showProxyHostDialog = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }

    // Proxy Port Edit Dialog
    if (showProxyPortDialog) {
        var tempPort by remember { mutableStateOf(proxyPort) }
        val portValidation = SettingsValidator.validateProxyPort(tempPort)
        val isPortValid = portValidation is SettingsValidator.ProxyPortValidationResult.Valid

        AlertDialog(
            onDismissRequest = { showProxyPortDialog = false },
            title = { Text(stringResource(R.string.setting_proxy_port)) },
            text = {
                OutlinedTextField(
                    value = tempPort,
                    onValueChange = { value ->
                        if (value.all { it.isDigit() }) {
                            tempPort = value
                        }
                    },
                    label = { Text(stringResource(R.string.setting_proxy_port)) },
                    placeholder = { Text(ConfigRepository.DEFAULT_PROXY_PORT.toString()) },
                    isError = !isPortValid,
                    supportingText = {
                        Text(
                            text = if (isPortValid) {
                                stringResource(R.string.proxy_port_helper_text)
                            } else {
                                stringResource(R.string.proxy_port_validation_error)
                            }
                        )
                    },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number)
                )
            },
            confirmButton = {
                Button(
                    enabled = isPortValid,
                    onClick = {
                        if (portValidation is SettingsValidator.ProxyPortValidationResult.Valid) {
                            proxyPort = portValidation.value.toString()
                            scope.launch { repository.setProxyPort(portValidation.value) }
                            showProxyPortDialog = false
                        }
                    }
                ) {
                    Text(stringResource(R.string.action_save))
                }
            },
            dismissButton = {
                TextButton(onClick = { showProxyPortDialog = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }

    // Selective Import Preview Dialog
    val preview = pendingImportPreview
    val importPayload = pendingImportJson
    if (preview != null && importPayload != null) {
        val isRestoring = backupOpState == BackupOperationState.Restoring
        val canConfirmImport = !isRestoring && (
            (importGeneralChecked && preview.hasGeneralSettings) ||
                (importFiltersChecked && preview.hasAppFilterLists)
            )
        val generalEnabled = preview.hasGeneralSettings && !isRestoring
        val filtersEnabled = preview.hasAppFilterLists && !isRestoring

        AlertDialog(
            onDismissRequest = {
                if (!isRestoring) {
                    pendingImportPreview = null
                    pendingImportJson = null
                }
            },
            properties = DialogProperties(
                dismissOnBackPress = !isRestoring,
                dismissOnClickOutside = !isRestoring
            ),
            title = { Text(stringResource(R.string.backup_import_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    preview.sourcePlatform?.let { platform ->
                        Text(
                            text = stringResource(R.string.backup_import_source, platform.uppercase()),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .alpha(if (preview.hasGeneralSettings) 1f else 0.5f)
                            .clickable(enabled = generalEnabled) {
                                importGeneralChecked = !importGeneralChecked
                            },
                        verticalAlignment = Alignment.Top,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Checkbox(
                            checked = importGeneralChecked && preview.hasGeneralSettings,
                            onCheckedChange = if (generalEnabled) {
                                { importGeneralChecked = it }
                            } else {
                                null
                            },
                            enabled = generalEnabled
                        )
                        Column(
                            modifier = Modifier.padding(top = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(
                                text = stringResource(R.string.backup_import_section_general),
                                style = MaterialTheme.typography.bodyLarge
                            )
                            if (preview.hasGeneralSettings) {
                                val modeSummary = formatPreviewModeLine(preview, resources)
                                if (modeSummary != null) {
                                    Text(
                                        text = modeSummary,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                Text(
                                    text = stringResource(
                                        R.string.backup_import_preview_dns,
                                        preview.nameserverCount
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = stringResource(
                                        R.string.backup_import_preview_rules,
                                        preview.customRuleCount,
                                        preview.excludeDomainCount,
                                        preview.ruleUpdateUrlCount
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            } else {
                                Text(
                                    text = stringResource(R.string.backup_import_section_unavailable),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .alpha(if (preview.hasAppFilterLists) 1f else 0.5f)
                            .clickable(enabled = filtersEnabled) {
                                importFiltersChecked = !importFiltersChecked
                            },
                        verticalAlignment = Alignment.Top,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Checkbox(
                            checked = importFiltersChecked && preview.hasAppFilterLists,
                            onCheckedChange = if (filtersEnabled) {
                                { importFiltersChecked = it }
                            } else {
                                null
                            },
                            enabled = filtersEnabled
                        )
                        Column(
                            modifier = Modifier.padding(top = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(
                                text = stringResource(R.string.backup_import_section_filters),
                                style = MaterialTheme.typography.bodyLarge
                            )
                            Text(
                                text = if (preview.hasAppFilterLists) {
                                    stringResource(
                                        R.string.backup_import_section_filters_desc,
                                        preview.whitelistPackageCount,
                                        preview.autoExcludedPackageCount
                                    )
                                } else {
                                    stringResource(R.string.backup_import_section_unavailable)
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = canConfirmImport,
                    onClick = {
                        if (backupOpState != BackupOperationState.Idle) return@Button
                        val payload = importPayload
                        val options = BackupImportOptions(
                            importGeneralSettings = importGeneralChecked && preview.hasGeneralSettings,
                            importAppFilterLists = importFiltersChecked && preview.hasAppFilterLists
                        )
                        backupOpState = BackupOperationState.Restoring
                        scope.launch {
                            try {
                                val result = repository.importBackupJson(payload, options)
                                if (result.restoredGeneralSettings) {
                                    val snapshot = repository.readConfigSnapshot()
                                    runCatching {
                                        SnirectClient.from(context).reloadRules(
                                            customRulesJson = snapshot.customRulesJson,
                                            excludeDomains = snapshot.excludeDomains
                                        )
                                    }.onFailure { e ->
                                        AppLogger.w("hot-reload after backup import skipped: ${e.message}")
                                    }
                                }
                                pendingImportPreview = null
                                pendingImportJson = null
                                Toast.makeText(
                                    context,
                                    resources.getString(R.string.backup_import_success),
                                    Toast.LENGTH_SHORT
                                ).show()
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: BackupValidationException) {
                                AppLogger.w("settings import apply validation failed: ${e.message}")
                                pendingImportPreview = null
                                pendingImportJson = null
                                importErrorMessage = e.error.toLocalizedMessage(resources)
                            } catch (e: Exception) {
                                AppLogger.e("settings import failed", e)
                                pendingImportPreview = null
                                pendingImportJson = null
                                importErrorMessage = resources.getString(R.string.backup_import_failed_generic)
                            } finally {
                                backupOpState = BackupOperationState.Idle
                            }
                        }
                    }
                ) {
                    if (isRestoring) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = LocalContentColor.current
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(stringResource(R.string.backup_action_restoring))
                    } else {
                        Text(stringResource(R.string.action_import))
                    }
                }
            },
            dismissButton = {
                TextButton(
                    enabled = !isRestoring,
                    onClick = {
                        pendingImportPreview = null
                        pendingImportJson = null
                    }
                ) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }

    // Import Error Dialog
    importErrorMessage?.let { errorMsg ->
        AlertDialog(
            onDismissRequest = { importErrorMessage = null },
            icon = {
                Icon(
                    Icons.Outlined.WarningAmber,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error
                )
            },
            title = { Text(stringResource(R.string.backup_import_failed_title)) },
            text = { Text(errorMsg) },
            confirmButton = {
                TextButton(onClick = { importErrorMessage = null }) {
                    Text(stringResource(R.string.action_ok))
                }
            }
        )
    }

    // Reset to Defaults Confirmation Dialog
    if (showResetDialog) {
        val isResetting = backupOpState == BackupOperationState.Resetting
        AlertDialog(
            onDismissRequest = {
                if (!isResetting) showResetDialog = false
            },
            properties = DialogProperties(
                dismissOnBackPress = !isResetting,
                dismissOnClickOutside = !isResetting
            ),
            icon = {
                Icon(
                    Icons.Outlined.WarningAmber,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error
                )
            },
            title = { Text(stringResource(R.string.reset_defaults_title)) },
            text = { Text(stringResource(R.string.reset_defaults_msg)) },
            confirmButton = {
                TextButton(
                    enabled = !isResetting,
                    onClick = {
                        if (backupOpState != BackupOperationState.Idle) return@TextButton
                        backupOpState = BackupOperationState.Resetting
                        scope.launch {
                            try {
                                repository.resetToDefaults()
                                runCatching {
                                    val client = SnirectClient.from(context)
                                    client.reloadRules(customRulesJson = "", excludeDomains = emptyList())
                                    client.resetUpstreamRules()
                                }.onFailure { e ->
                                    AppLogger.w("rules reset during factory reset skipped: ${e.message}")
                                }
                                showResetDialog = false
                                Toast.makeText(
                                    context,
                                    resources.getString(R.string.reset_defaults_success),
                                    Toast.LENGTH_SHORT
                                ).show()
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Exception) {
                                AppLogger.e("settings reset failed", e)
                                showResetDialog = false
                                Toast.makeText(
                                    context,
                                    resources.getString(R.string.reset_defaults_failed),
                                    Toast.LENGTH_LONG
                                ).show()
                            } finally {
                                backupOpState = BackupOperationState.Idle
                            }
                        }
                    }
                ) {
                    if (isResetting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.error
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = stringResource(R.string.backup_action_resetting),
                            color = MaterialTheme.colorScheme.error
                        )
                    } else {
                        Text(
                            text = stringResource(R.string.action_reset),
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
            },
            dismissButton = {
                TextButton(
                    enabled = !isResetting,
                    onClick = { showResetDialog = false }
                ) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }
}

internal fun BackupValidationError.toLocalizedMessage(resources: Resources): String = when (this) {
    BackupValidationError.FileTooLarge -> resources.getString(R.string.backup_file_too_large)

    BackupValidationError.EmptyFile -> resources.getString(R.string.backup_error_empty_file)

    BackupValidationError.InvalidJson -> resources.getString(R.string.backup_error_invalid_json)

    BackupValidationError.MissingSchemaVersion -> resources.getString(R.string.backup_error_missing_schema_version)

    is BackupValidationError.UnsupportedSchemaVersion -> resources.getString(
        R.string.backup_error_unsupported_schema_version,
        version,
        maxSupported
    )

    is BackupValidationError.InvalidSchemaVersion -> resources.getString(R.string.backup_error_invalid_schema_version)

    BackupValidationError.NoRecognizedSettings -> resources.getString(R.string.backup_error_no_recognized_settings)

    BackupValidationError.NoSectionsSelected -> resources.getString(R.string.backup_error_no_sections_selected)

    BackupValidationError.SelectedSectionsUnavailable -> resources.getString(R.string.backup_error_sections_unavailable)

    is BackupValidationError.InvalidMtu -> resources.getString(R.string.backup_error_invalid_mtu, min, max)

    BackupValidationError.InvalidIpv6Mode -> resources.getString(R.string.backup_error_invalid_ipv6_mode)

    BackupValidationError.InvalidLanguage -> resources.getString(R.string.backup_error_invalid_language)

    BackupValidationError.InvalidUpdateCheckInterval -> resources.getString(
        R.string.backup_error_invalid_update_interval
    )

    BackupValidationError.InvalidFilterMode -> resources.getString(R.string.backup_error_invalid_filter_mode)

    BackupValidationError.InvalidRunMode -> resources.getString(R.string.backup_error_invalid_run_mode)

    BackupValidationError.InvalidProxyHost -> resources.getString(R.string.backup_error_invalid_proxy_host)

    is BackupValidationError.InvalidProxyPort -> resources.getString(R.string.backup_error_invalid_proxy_port, min, max)

    BackupValidationError.EmptyUpstreamDnsEntry -> resources.getString(R.string.backup_error_empty_upstream_dns)

    BackupValidationError.InvalidUpstreamDns -> resources.getString(R.string.backup_error_invalid_upstream_dns)

    BackupValidationError.DuplicateUpstreamDns -> resources.getString(R.string.backup_error_duplicate_upstream_dns)

    BackupValidationError.InvalidBootstrapDns -> resources.getString(R.string.backup_error_invalid_bootstrap_dns)

    BackupValidationError.InvalidLogLevel -> resources.getString(R.string.backup_error_invalid_log_level)

    BackupValidationError.InvalidCheckHostname -> resources.getString(R.string.backup_error_invalid_check_hostname)

    BackupValidationError.InvalidPackageName -> resources.getString(R.string.backup_error_invalid_package_name)

    BackupValidationError.InvalidCustomRules -> resources.getString(R.string.backup_error_invalid_custom_rules)

    BackupValidationError.InvalidExcludeDomain -> resources.getString(R.string.backup_error_invalid_exclude_domain)

    BackupValidationError.InvalidRuleUpdateUrl -> resources.getString(R.string.backup_error_invalid_rule_update_url)
}

internal fun formatProxyEndpoint(host: String?, port: Int?): String? {
    val cleanHost = host?.trim()?.takeIf { it.isNotEmpty() }
    val formattedHost = if (cleanHost != null && cleanHost.contains(':') && !cleanHost.startsWith('[')) {
        "[$cleanHost]"
    } else {
        cleanHost
    }
    return when {
        formattedHost != null && port != null -> "$formattedHost:$port"
        formattedHost != null -> formattedHost
        port != null -> ":$port"
        else -> null
    }
}

internal fun formatPreviewModeLine(preview: BackupPreview, resources: Resources): String? {
    val endpoint = formatProxyEndpoint(preview.proxyHost, preview.proxyPort)
    return when (preview.runMode) {
        ConfigRepository.MODE_PROXY -> {
            val modeLabel = resources.getString(R.string.option_mode_proxy)
            if (endpoint != null) {
                resources.getString(R.string.backup_import_preview_mode_proxy_endpoint, modeLabel, endpoint)
            } else {
                resources.getString(R.string.backup_import_preview_mode, modeLabel)
            }
        }

        ConfigRepository.MODE_VPN -> {
            val modeLabel = resources.getString(R.string.option_mode_vpn)
            resources.getString(R.string.backup_import_preview_mode, modeLabel)
        }

        else -> endpoint?.let { resources.getString(R.string.backup_import_preview_proxy_endpoint, it) }
    }
}

private fun readBoundedUtf8Text(context: Context, uri: Uri, maxBytes: Int): String {
    val input = context.contentResolver.openInputStream(uri)
        ?: throw IOException("Could not open input stream for $uri")
    return try {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            total += read
            if (total > maxBytes) {
                throw BackupValidationException(
                    error = BackupValidationError.FileTooLarge,
                    message = "Backup file exceeds the 1 MiB size limit ($total bytes)."
                )
            }
            out.write(buffer, 0, read)
        }
        out.toString(Charsets.UTF_8.name())
    } finally {
        input.close()
    }
}
