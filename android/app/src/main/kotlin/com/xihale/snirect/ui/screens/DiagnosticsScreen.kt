package com.xihale.snirect.ui.screens

import android.content.Intent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.NetworkCheck
import androidx.compose.material.icons.outlined.RemoveCircleOutline
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.Speed
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import com.xihale.snirect.BuildConfig
import com.xihale.snirect.MainActivity
import com.xihale.snirect.R
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.ktlib.DiagnosticStageResult
import com.xihale.snirect.ktlib.DnsProbeSummary
import com.xihale.snirect.ktlib.HostTestResult
import com.xihale.snirect.ktlib.SnirectClient
import com.xihale.snirect.ktlib.SnirectEngineConfig
import com.xihale.snirect.ui.components.AppScreenScaffold
import com.xihale.snirect.ui.components.SettingsGroup
import com.xihale.snirect.ui.theme.SnirectSpacing
import com.xihale.snirect.util.AppLogger
import com.xihale.snirect.util.DnsProbe
import kotlinx.coroutines.launch

private val QUICK_TEST_DOMAINS = listOf("github.com", "google.com", "wikipedia.org")

@Composable
fun DiagnosticsScreen(
    navController: NavController,
    repository: ConfigRepository,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var nameservers by remember { mutableStateOf<List<String>>(emptyList()) }
    var bootstrapDns by remember { mutableStateOf<List<String>>(emptyList()) }
    var checkHostname by remember { mutableStateOf(true) }
    var ipv6Mode by remember { mutableIntStateOf(ConfigRepository.IPV6_MODE_EXCLUDE_V6) }
    var customRulesPath by remember { mutableStateOf("") }
    var customRulesJson by remember { mutableStateOf("") }
    var excludeDomains by remember { mutableStateOf<List<String>>(emptyList()) }
    var ruleUpdateUrls by remember { mutableStateOf<List<String>>(emptyList()) }

    var hostInput by remember { mutableStateOf("github.com") }
    var testingHost by remember { mutableStateOf(false) }
    var hostResult by remember { mutableStateOf<HostTestResult?>(null) }

    var probingDns by remember { mutableStateOf(false) }
    var dnsSummary by remember { mutableStateOf<DnsProbeSummary?>(null) }

    var exporting by remember { mutableStateOf(false) }
    var exportError by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) { repository.nameservers.collect { nameservers = it } }
    LaunchedEffect(Unit) { repository.bootstrapDns.collect { bootstrapDns = it } }
    LaunchedEffect(Unit) { repository.checkHostname.collect { checkHostname = it } }
    LaunchedEffect(Unit) { repository.ipv6Mode.collect { ipv6Mode = it } }
    LaunchedEffect(Unit) { repository.customRulesPath.collect { customRulesPath = it } }
    LaunchedEffect(Unit) { repository.customRulesJson.collect { customRulesJson = it } }
    LaunchedEffect(Unit) { repository.excludeDomains.collect { excludeDomains = it } }
    LaunchedEffect(Unit) { repository.ruleUpdateUrls.collect { ruleUpdateUrls = it } }

    fun currentConfig(): SnirectEngineConfig = SnirectEngineConfig(
        nameservers = nameservers,
        bootstrapDns = bootstrapDns,
        checkHostname = checkHostname,
        enableIpv6 = ipv6Mode == ConfigRepository.IPV6_MODE_FULL_V6,
        customRulesPath = customRulesPath,
        customRulesJson = customRulesJson,
        excludeDomains = excludeDomains,
        ruleUpdateUrls = ruleUpdateUrls,
    )

    fun runHostTest(target: String) {
        val trimmed = target.trim()
        if (trimmed.isEmpty() || testingHost) return
        hostInput = trimmed
        testingHost = true
        scope.launch {
            try {
                hostResult = SnirectClient.from(context).testHost(trimmed, currentConfig())
            } catch (e: Exception) {
                AppLogger.e("domain test failed", e)
                hostResult = HostTestResult(
                    host = trimmed,
                    port = "443",
                    ok = false,
                    stages = listOf(
                        DiagnosticStageResult(
                            name = "rules",
                            ok = false,
                            error = e.message ?: e.toString(),
                        )
                    )
                )
            } finally {
                testingHost = false
            }
        }
    }

    AppScreenScaffold(
        title = stringResource(R.string.diagnostics_title),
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
            // 1. DOMAIN CONNECTIVITY TESTER
            SettingsGroup(title = stringResource(R.string.diag_group_domain_test)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    OutlinedTextField(
                        value = hostInput,
                        onValueChange = { hostInput = it },
                        label = { Text(stringResource(R.string.diag_host_label)) },
                        placeholder = { Text("example.com") },
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Go),
                        keyboardActions = KeyboardActions(onGo = { runHostTest(hostInput) }),
                        modifier = Modifier.fillMaxWidth(),
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        QUICK_TEST_DOMAINS.forEach { domain ->
                            AssistChip(
                                onClick = { runHostTest(domain) },
                                label = { Text(domain, style = MaterialTheme.typography.labelSmall) },
                            )
                        }
                    }

                    Button(
                        onClick = { runHostTest(hostInput) },
                        enabled = !testingHost && hostInput.isNotBlank(),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        if (testingHost) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary,
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(stringResource(R.string.diag_running))
                        } else {
                            Icon(Icons.Outlined.NetworkCheck, contentDescription = null)
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(stringResource(R.string.diag_run_test))
                        }
                    }

                    hostResult?.let { res ->
                        HorizontalDivider(color = MaterialTheme.colorScheme.surfaceContainerLow)
                        HostTestResultView(res)
                    }
                }
            }

            // 2. DNS UPSTREAM PROBE
            SettingsGroup(title = stringResource(R.string.diag_group_dns_probe)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    OutlinedButton(
                        onClick = {
                            if (probingDns) return@OutlinedButton
                            probingDns = true
                            scope.launch {
                                try {
                                    dnsSummary = DnsProbe.testAll(context, nameservers, bootstrapDns)
                                } catch (e: Exception) {
                                    AppLogger.e("DNS probe failed", e)
                                } finally {
                                    probingDns = false
                                }
                            }
                        },
                        enabled = !probingDns,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        if (probingDns) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(stringResource(R.string.dns_test_running))
                        } else {
                            Icon(Icons.Outlined.Speed, contentDescription = null)
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(stringResource(R.string.diag_probe_dns))
                        }
                    }

                    dnsSummary?.results?.forEach { item ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Icon(
                                imageVector = if (item.ok) Icons.Outlined.CheckCircle else Icons.Outlined.ErrorOutline,
                                contentDescription = null,
                                tint = if (item.ok) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.error,
                                modifier = Modifier.size(18.dp),
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = item.upstream,
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                )
                                Text(
                                    text = if (item.ok) {
                                        stringResource(R.string.dns_test_ok, item.durationMs)
                                    } else {
                                        item.error.ifBlank { item.category }
                                    },
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (item.ok) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.error,
                                )
                            }
                        }
                    }
                }
            }

            // 3. EXPORT SANITIZED DIAGNOSTIC REPORT
            SettingsGroup(title = stringResource(R.string.diag_group_export)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = stringResource(R.string.diag_export_desc),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Button(
                        onClick = {
                            if (exporting) return@Button
                            exporting = true
                            exportError = null
                            scope.launch {
                                try {
                                    val client = SnirectClient.from(context)
                                    val caInstalled = runCatching { client.isCaCertificateInstalled() }.getOrDefault(false)
                                    val recentLogs = MainActivity.logSnapshot.entries
                                        .takeLast(100)
                                        .joinToString("\n") { "[${it.level.name}] ${it.message}" }
                                    val exported = client.exportDiagnostics(
                                        config = currentConfig(),
                                        caInstalled = caInstalled,
                                        appVersion = BuildConfig.VERSION_NAME,
                                        recentLogs = recentLogs,
                                    )
                                    if (!exported.ok || exported.text.isBlank()) {
                                        exportError = exported.error.ifBlank { "export failed" }
                                    } else {
                                        val shareIntent = Intent(Intent.ACTION_SEND).apply {
                                            type = "text/plain"
                                            putExtra(Intent.EXTRA_SUBJECT, "Snirect Diagnostic Report")
                                            putExtra(Intent.EXTRA_TEXT, exported.text)
                                        }
                                        context.startActivity(Intent.createChooser(shareIntent, context.getString(R.string.diag_export_share)))
                                    }
                                } catch (e: Exception) {
                                    AppLogger.e("diagnostic export failed", e)
                                    exportError = e.message ?: e.toString()
                                } finally {
                                    exporting = false
                                }
                            }
                        },
                        enabled = !exporting,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        if (exporting) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary,
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(stringResource(R.string.diag_exporting))
                        } else {
                            Icon(Icons.Outlined.Share, contentDescription = null)
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(stringResource(R.string.diag_export_share))
                        }
                    }
                    exportError?.let { err ->
                        Text(
                            text = err,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun HostTestResultView(res: HostTestResult) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = "${res.host}:${res.port}",
                style = MaterialTheme.typography.titleSmall.copy(fontFamily = FontFamily.Monospace),
            )
            Text(
                text = if (res.ok) "PASS (${res.totalDurationMs} ms)" else "FAIL (${res.totalDurationMs} ms)",
                style = MaterialTheme.typography.labelMedium,
                color = if (res.ok) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.error,
            )
        }

        res.stages.forEach { stage ->
            val icon = when {
                stage.skipped -> Icons.Outlined.RemoveCircleOutline
                stage.ok -> Icons.Outlined.CheckCircle
                else -> Icons.Outlined.ErrorOutline
            }
            val tint = when {
                stage.skipped -> MaterialTheme.colorScheme.onSurfaceVariant
                stage.ok -> MaterialTheme.colorScheme.tertiary
                else -> MaterialTheme.colorScheme.error
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.Top,
            ) {
                Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(18.dp))
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = stage.name.uppercase(),
                            style = MaterialTheme.typography.labelMedium,
                            color = tint,
                        )
                        if (!stage.skipped) {
                            Text(
                                text = "${stage.durationMs} ms",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    if (stage.detail.isNotBlank()) {
                        Text(
                            text = stage.detail,
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    if (!stage.skipped && !stage.ok) {
                        if (stage.error.isNotBlank()) {
                            Text(
                                text = if (stage.category.isNotBlank()) "[${stage.category}] ${stage.error}" else stage.error,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                        if (stage.hint.isNotBlank()) {
                            Text(
                                text = stage.hint,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                    }
                }
            }
        }
    }
}
