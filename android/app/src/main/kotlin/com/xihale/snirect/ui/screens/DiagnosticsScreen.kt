package com.xihale.snirect.ui.screens

import android.content.Context
import android.content.Intent
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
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
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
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
import com.xihale.snirect.data.repository.EngineConfigBuilder
import com.xihale.snirect.ktlib.DnsProbeSummary
import com.xihale.snirect.ktlib.HostTestResult
import com.xihale.snirect.ktlib.SnirectClient
import com.xihale.snirect.ktlib.SnirectEngineConfig
import com.xihale.snirect.ui.components.AppScreenScaffold
import com.xihale.snirect.ui.components.SettingsGroup
import com.xihale.snirect.ui.theme.SnirectSpacing
import com.xihale.snirect.util.AppLogger
import com.xihale.snirect.util.DnsProbe
import java.util.Locale
import kotlinx.coroutines.launch

private val QUICK_TEST_DOMAINS = listOf("github.com", "google.com", "wikipedia.org")

internal fun buildDiagnosticsEngineConfig(
    nameservers: List<String>,
    bootstrapDns: List<String>,
    checkHostname: Boolean,
    ipv6Mode: Int,
    mtu: Int,
    logLevel: String,
    customRulesJson: String = "",
    excludeDomains: List<String> = emptyList(),
    ruleUpdateUrls: List<String> = emptyList()
): SnirectEngineConfig = EngineConfigBuilder.build(
    nameservers = nameservers,
    bootstrapDns = bootstrapDns,
    checkHostname = checkHostname,
    ipv6Mode = ipv6Mode,
    logLevel = logLevel,
    customRulesJson = customRulesJson,
    excludeDomains = excludeDomains,
    ruleUpdateUrls = ruleUpdateUrls,
    mtu = mtu
)

@StringRes
internal fun diagnosticStageStringRes(stageName: String): Int? = when (stageName.trim().lowercase(Locale.ROOT)) {
    "rules" -> R.string.diag_stage_rules
    "dns" -> R.string.diag_stage_dns
    "tls" -> R.string.diag_stage_tls
    "cert" -> R.string.diag_stage_cert
    else -> null
}

@StringRes
internal fun diagnosticCategoryStringRes(category: String): Int? = when (category.trim().lowercase(Locale.ROOT)) {
    "dns_timeout" -> R.string.diag_category_dns_timeout
    "dns_error" -> R.string.diag_category_dns_error
    "sinkhole_ip" -> R.string.diag_category_sinkhole_ip
    "tcp_timeout" -> R.string.diag_category_tcp_timeout
    "tcp_refused" -> R.string.diag_category_tcp_refused
    "tcp_reset" -> R.string.diag_category_tcp_reset
    "tcp_error" -> R.string.diag_category_tcp_error
    "tls_timeout" -> R.string.diag_category_tls_timeout
    "tls_handshake_abort" -> R.string.diag_category_tls_handshake_abort
    "tls_error" -> R.string.diag_category_tls_error
    "cert_expired" -> R.string.diag_category_cert_expired
    "cert_untrusted" -> R.string.diag_category_cert_untrusted
    "cert_mismatch" -> R.string.diag_category_cert_mismatch
    "cert_missing" -> R.string.diag_category_cert_missing
    "cert_error" -> R.string.diag_category_cert_error
    "invalid_input" -> R.string.diag_category_invalid_input
    else -> null
}

internal fun formatFallbackDiagnosticToken(raw: String): String {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) return ""
    return trimmed
        .split('_', '-', ' ')
        .filter { it.isNotEmpty() }
        .joinToString(" ") { part ->
            part.lowercase(Locale.ROOT).replaceFirstChar { ch ->
                if (ch.isLowerCase()) ch.titlecase(Locale.ROOT) else ch.toString()
            }
        }
}

internal fun resolveDiagnosticStageLabel(context: Context, stageName: String): String {
    val resId = diagnosticStageStringRes(stageName)
    return if (resId != null) context.getString(resId) else formatFallbackDiagnosticToken(stageName)
}

internal fun resolveDiagnosticCategoryLabel(context: Context, category: String): String {
    val resId = diagnosticCategoryStringRes(category)
    return if (resId != null) context.getString(resId) else formatFallbackDiagnosticToken(category)
}

internal fun formatDiagnosticErrorLine(categoryLabel: String, error: String, fallback: String): String {
    val trimmedCategory = categoryLabel.trim()
    val trimmedError = error.trim()
    return when {
        trimmedCategory.isNotEmpty() && trimmedError.isNotEmpty() -> "$trimmedCategory: $trimmedError"
        trimmedCategory.isNotEmpty() -> trimmedCategory
        trimmedError.isNotEmpty() -> trimmedError
        else -> fallback
    }
}

internal fun formatDiagnosticException(throwable: Throwable, fallback: String): String =
    throwable.message?.trim()?.takeIf { it.isNotEmpty() } ?: fallback

internal fun resolveTopLevelDnsProbeError(caughtError: String?, summary: DnsProbeSummary?): String? =
    caughtError?.trim()?.takeIf { it.isNotEmpty() }
        ?: summary?.error?.trim()?.takeIf { it.isNotEmpty() }

@Composable
private fun localizedStageLabel(stageName: String): String {
    val resId = diagnosticStageStringRes(stageName)
    return if (resId != null) stringResource(resId) else formatFallbackDiagnosticToken(stageName)
}

@Composable
private fun localizedCategoryLabel(category: String): String {
    val resId = diagnosticCategoryStringRes(category)
    return if (resId != null) stringResource(resId) else formatFallbackDiagnosticToken(category)
}

@Composable
private fun DiagnosticErrorBanner(message: String, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.errorContainer
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(
                imageVector = Icons.Outlined.ErrorOutline,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onErrorContainer,
                modifier = Modifier
                    .padding(top = 1.dp)
                    .size(18.dp)
            )
            Text(
                text = message,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onErrorContainer,
                modifier = Modifier.weight(1f)
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DiagnosticsScreen(navController: NavController, repository: ConfigRepository) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val hostTestFailedFallback = stringResource(R.string.diag_host_test_failed)
    val dnsProbeFailedFallback = stringResource(R.string.diag_dns_probe_failed)
    val exportFailedFallback = stringResource(R.string.diag_export_failed)
    val exportSubject = stringResource(R.string.diag_export_subject)
    val exportShareTitle = stringResource(R.string.diag_export_share)

    var nameservers by remember { mutableStateOf<List<String>>(emptyList()) }
    var bootstrapDns by remember { mutableStateOf<List<String>>(emptyList()) }
    var checkHostname by remember { mutableStateOf(true) }
    var ipv6Mode by remember { mutableIntStateOf(ConfigRepository.IPV6_MODE_EXCLUDE_V6) }
    var mtu by remember { mutableIntStateOf(1500) }
    var logLevel by remember { mutableStateOf("info") }
    var customRulesJson by remember { mutableStateOf("") }
    var excludeDomains by remember { mutableStateOf<List<String>>(emptyList()) }
    var ruleUpdateUrls by remember { mutableStateOf<List<String>>(emptyList()) }

    var hostInput by remember { mutableStateOf("github.com") }
    var testingHost by remember { mutableStateOf(false) }
    var hostResult by remember { mutableStateOf<HostTestResult?>(null) }
    var hostError by remember { mutableStateOf<String?>(null) }

    var probingDns by remember { mutableStateOf(false) }
    var dnsSummary by remember { mutableStateOf<DnsProbeSummary?>(null) }
    var dnsProbeError by remember { mutableStateOf<String?>(null) }

    var exporting by remember { mutableStateOf(false) }
    var exportError by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) { repository.nameservers.collect { nameservers = it } }
    LaunchedEffect(Unit) { repository.bootstrapDns.collect { bootstrapDns = it } }
    LaunchedEffect(Unit) { repository.checkHostname.collect { checkHostname = it } }
    LaunchedEffect(Unit) { repository.ipv6Mode.collect { ipv6Mode = it } }
    LaunchedEffect(Unit) { repository.mtu.collect { mtu = it } }
    LaunchedEffect(Unit) { repository.logLevel.collect { logLevel = it } }
    LaunchedEffect(Unit) { repository.customRulesJson.collect { customRulesJson = it } }
    LaunchedEffect(Unit) { repository.excludeDomains.collect { excludeDomains = it } }
    LaunchedEffect(Unit) { repository.ruleUpdateUrls.collect { ruleUpdateUrls = it } }

    fun currentConfig(): SnirectEngineConfig = buildDiagnosticsEngineConfig(
        nameservers = nameservers,
        bootstrapDns = bootstrapDns,
        checkHostname = checkHostname,
        ipv6Mode = ipv6Mode,
        mtu = mtu,
        logLevel = logLevel,
        customRulesJson = customRulesJson,
        excludeDomains = excludeDomains,
        ruleUpdateUrls = ruleUpdateUrls
    )

    fun runHostTest(target: String) {
        val trimmed = target.trim()
        if (trimmed.isEmpty() || testingHost) return
        hostInput = trimmed
        testingHost = true
        hostError = null
        scope.launch {
            try {
                hostResult = SnirectClient.from(context).testHost(trimmed, currentConfig())
            } catch (e: Exception) {
                AppLogger.e("domain test failed", e)
                hostResult = null
                hostError = formatDiagnosticException(e, hostTestFailedFallback)
            } finally {
                testingHost = false
            }
        }
    }

    AppScreenScaffold(
        title = stringResource(R.string.diagnostics_title),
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
            // 1. DOMAIN CONNECTIVITY TESTER
            SettingsGroup(title = stringResource(R.string.diag_group_domain_test)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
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
                        modifier = Modifier.fillMaxWidth()
                    )

                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        QUICK_TEST_DOMAINS.forEach { domain ->
                            AssistChip(
                                onClick = { runHostTest(domain) },
                                label = { Text(domain, style = MaterialTheme.typography.labelSmall) }
                            )
                        }
                    }

                    Button(
                        onClick = { runHostTest(hostInput) },
                        enabled = !testingHost && hostInput.isNotBlank(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        if (testingHost) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(stringResource(R.string.diag_running))
                        } else {
                            Icon(Icons.Outlined.NetworkCheck, contentDescription = null)
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(stringResource(R.string.diag_run_test))
                        }
                    }

                    hostError?.let { err ->
                        DiagnosticErrorBanner(message = err)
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
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            if (probingDns) return@OutlinedButton
                            probingDns = true
                            dnsProbeError = null
                            scope.launch {
                                try {
                                    val summary = DnsProbe.testAll(context, nameservers, bootstrapDns)
                                    dnsSummary = summary
                                    dnsProbeError = summary.error.trim().takeIf { it.isNotEmpty() }
                                } catch (e: Exception) {
                                    AppLogger.e("DNS probe failed", e)
                                    dnsSummary = null
                                    dnsProbeError = formatDiagnosticException(
                                        e,
                                        dnsProbeFailedFallback
                                    )
                                } finally {
                                    probingDns = false
                                }
                            }
                        },
                        enabled = !probingDns,
                        modifier = Modifier.fillMaxWidth()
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

                    resolveTopLevelDnsProbeError(dnsProbeError, dnsSummary)?.let { err ->
                        DiagnosticErrorBanner(message = err)
                    }

                    val unknownErrorFallback = stringResource(R.string.dns_test_error_unknown)
                    dnsSummary?.results?.forEach { item ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.Top,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Icon(
                                imageVector = if (item.ok) Icons.Outlined.CheckCircle else Icons.Outlined.ErrorOutline,
                                contentDescription = null,
                                tint = if (item.ok) {
                                    MaterialTheme.colorScheme.tertiary
                                } else {
                                    MaterialTheme.colorScheme.error
                                },
                                modifier = Modifier
                                    .padding(top = 1.dp)
                                    .size(18.dp)
                            )
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(2.dp)
                            ) {
                                Text(
                                    text = item.upstream,
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace)
                                )
                                Text(
                                    text = if (item.ok) {
                                        stringResource(R.string.dns_test_ok, item.durationMs)
                                    } else {
                                        formatDiagnosticErrorLine(
                                            categoryLabel = localizedCategoryLabel(item.category),
                                            error = item.error,
                                            fallback = unknownErrorFallback
                                        )
                                    },
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (item.ok) {
                                        MaterialTheme.colorScheme.tertiary
                                    } else {
                                        MaterialTheme.colorScheme.error
                                    }
                                )
                                if (!item.ok && item.hint.isNotBlank()) {
                                    Text(
                                        text = item.hint,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                }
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
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = stringResource(R.string.diag_export_desc),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Button(
                        onClick = {
                            if (exporting) return@Button
                            exporting = true
                            exportError = null
                            scope.launch {
                                try {
                                    val client = SnirectClient.from(context)
                                    val caInstalled = runCatching {
                                        client.isCaCertificateInstalled(forceRefresh = true)
                                    }.getOrDefault(false)
                                    val recentLogs = MainActivity.logSnapshot.entries
                                        .takeLast(100)
                                        .joinToString("\n") { "[${it.level.name}] ${it.message}" }
                                    val exported = client.exportDiagnostics(
                                        config = currentConfig(),
                                        caInstalled = caInstalled,
                                        appVersion = BuildConfig.VERSION_NAME,
                                        recentLogs = recentLogs
                                    )
                                    if (!exported.ok || exported.text.isBlank()) {
                                        exportError = exported.error.ifBlank {
                                            exportFailedFallback
                                        }
                                    } else {
                                        val shareIntent = Intent(Intent.ACTION_SEND).apply {
                                            type = "text/plain"
                                            putExtra(Intent.EXTRA_SUBJECT, exportSubject)
                                            putExtra(Intent.EXTRA_TEXT, exported.text)
                                        }
                                        context.startActivity(Intent.createChooser(shareIntent, exportShareTitle))
                                    }
                                } catch (e: Exception) {
                                    AppLogger.e("diagnostic export failed", e)
                                    exportError = formatDiagnosticException(
                                        e,
                                        exportFailedFallback
                                    )
                                } finally {
                                    exporting = false
                                }
                            }
                        },
                        enabled = !exporting,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        if (exporting) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary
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
                        DiagnosticErrorBanner(message = err)
                    }
                }
            }
        }
    }
}

@Composable
private fun HostTestResultView(res: HostTestResult) {
    val unknownErrorFallback = stringResource(R.string.dns_test_error_unknown)
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "${res.host}:${res.port}",
                style = MaterialTheme.typography.titleSmall.copy(fontFamily = FontFamily.Monospace)
            )
            Text(
                text = if (res.ok) {
                    stringResource(R.string.diag_result_pass, res.totalDurationMs)
                } else {
                    stringResource(R.string.diag_result_fail, res.totalDurationMs)
                },
                style = MaterialTheme.typography.labelMedium,
                color = if (res.ok) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.error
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
                verticalAlignment = Alignment.Top
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = tint,
                    modifier = Modifier
                        .padding(top = 1.dp)
                        .size(18.dp)
                )
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = localizedStageLabel(stage.name),
                            style = MaterialTheme.typography.labelMedium,
                            color = tint
                        )
                        Text(
                            text = if (stage.skipped) {
                                stringResource(R.string.diag_stage_skipped)
                            } else {
                                stringResource(R.string.diag_duration_ms, stage.durationMs)
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    if (stage.detail.isNotBlank()) {
                        Text(
                            text = stage.detail,
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    if (!stage.skipped && !stage.ok) {
                        val errorLine = formatDiagnosticErrorLine(
                            categoryLabel = localizedCategoryLabel(stage.category),
                            error = stage.error,
                            fallback = unknownErrorFallback
                        )
                        Text(
                            text = errorLine,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                        if (stage.hint.isNotBlank()) {
                            Text(
                                text = stage.hint,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                    }
                }
            }
        }
    }
}
