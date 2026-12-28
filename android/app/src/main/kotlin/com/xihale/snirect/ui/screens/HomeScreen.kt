package com.xihale.snirect.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.SystemClock
import android.widget.Toast
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.outlined.HelpOutline
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import androidx.navigation.NavController
import com.xihale.snirect.BuildConfig
import com.xihale.snirect.MainViewModel
import com.xihale.snirect.R
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.ktlib.AppUpdate
import com.xihale.snirect.service.VpnStatusManager
import com.xihale.snirect.service.VpnUiState
import com.xihale.snirect.ui.components.UpdateCheckDialogs
import com.xihale.snirect.ui.components.checkForUpdate
import com.xihale.snirect.ui.theme.SnirectMotion
import com.xihale.snirect.ui.theme.SnirectOnWarning
import com.xihale.snirect.ui.theme.SnirectSpacing
import com.xihale.snirect.ui.theme.SnirectWarningSoft
import com.xihale.snirect.ui.theme.pressScale
import com.xihale.snirect.util.AppLogger
import com.xihale.snirect.util.SettingsValidator
import java.util.Locale
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(navController: NavController, viewModel: MainViewModel, repository: ConfigRepository) {
    val context = LocalContext.current

    // Cached on the activity ViewModel so popping back to Home does not
    // walk AndroidCAStore again (or flash the "checking" spinner).
    val isCertInstalled = viewModel.isCertInstalled
    var showCertPrompt by remember { mutableStateOf(false) }
    var didPromptCert by rememberSaveable { mutableStateOf(false) }
    var didAttemptAutoStart by rememberSaveable { mutableStateOf(false) }
    // Only set (and shown) when the silent auto-check finds a newer release;
    // "up to date" and errors stay silent — manual checks live in Settings.
    var updateResult by remember { mutableStateOf<AppUpdate?>(null) }

    LaunchedEffect(Unit) { viewModel.ensureCertStatus() }
    LaunchedEffect(isCertInstalled) {
        if (didPromptCert || isCertInstalled != false) return@LaunchedEffect
        val skipCheck = repository.skipCertCheck.first()
        if (!skipCheck) {
            didPromptCert = true
            showCertPrompt = true
        }
    }

// Dialog icon
    if (showCertPrompt) {
        AlertDialog(
            onDismissRequest = { showCertPrompt = false },
            icon = {
                Icon(
                    Icons.Outlined.WarningAmber,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error
                )
            },
            title = { Text(stringResource(R.string.cert_required_title)) },
            text = { Text(stringResource(R.string.cert_required_msg)) },
            confirmButton = {
                Button(
                    onClick = {
                        showCertPrompt = false
                        navController.navigate("help")
                    }
                ) {
                    Text(stringResource(R.string.action_view_guide))
                }
            },
            dismissButton = {
                TextButton(onClick = { showCertPrompt = false }) {
                    Text(stringResource(R.string.action_later))
                }
            }
        )
    }

    // Silent background update check (Settings → About controls it). Only a
    // newer release surfaces as a dialog; "up to date" is invisible and a
    // failed check is logged, leaving lastUpdateCheck untouched so the next
    // launch retries.
    LaunchedEffect(Unit) {
        val snapshot = repository.readConfigSnapshot()
        if (!snapshot.autoUpdateCheck) return@LaunchedEffect
        val intervalMs = ConfigRepository.updateIntervalMs(snapshot.updateCheckInterval)
        val last = snapshot.lastUpdateCheck
        if (System.currentTimeMillis() - last < intervalMs) return@LaunchedEffect
        try {
            val info = checkForUpdate(context)
            repository.setLastUpdateCheck(System.currentTimeMillis())
            if (info.newer) updateResult = info
        } catch (e: Exception) {
            AppLogger.w("auto update check failed: ${e.message}")
        }
    }

    UpdateCheckDialogs(
        updateResult = updateResult,
        updateError = null,
        onClearResult = { updateResult = null },
        onClearError = {}
    )

    LaunchedEffect(isCertInstalled) {
        if (didAttemptAutoStart || isCertInstalled == null) return@LaunchedEffect
        didAttemptAutoStart = true
        val snapshot = repository.readConfigSnapshot()
        if (shouldAutoStartVpn(
                activateOnStartup = snapshot.activateOnStartup,
                isCertInstalled = isCertInstalled,
                skipCertCheck = snapshot.skipCertCheck,
                vpnUiState = viewModel.vpnUiState
            )
        ) {
            AppLogger.i("Auto-activation: Triggering VPN flow...")
            viewModel.toggleVpn(context)
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
        topBar = {
            // Content never scrolls under the bar, so the container must match
            // the scaffold background exactly — translucency only adds a seam.
            TopAppBar(
                title = {
                    Text(
                        text = stringResource(R.string.app_name),
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                },
                actions = {
                    IconButton(onClick = { navController.navigate("help") }) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Outlined.HelpOutline,
                            contentDescription = stringResource(R.string.help_title),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    IconButton(onClick = { navController.navigate("logs") }) {
                        Icon(
                            imageVector = Icons.Outlined.Terminal,
                            contentDescription = stringResource(R.string.logs_title),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    IconButton(onClick = { navController.navigate("settings") }) {
                        Icon(
                            imageVector = Icons.Outlined.Settings,
                            contentDescription = stringResource(R.string.settings_title),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                )
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = SnirectSpacing.marginMobile, vertical = SnirectSpacing.medium),
            verticalArrangement = Arrangement.spacedBy(SnirectSpacing.large)
        ) {
            val vpnUiState = viewModel.vpnUiState
            val sessionStartElapsedMs by VpnStatusManager.sessionStartElapsedMs.collectAsState()
            val activeMode by VpnStatusManager.activeMode.collectAsState()
            val savedRunMode by repository.runMode.collectAsState(initial = ConfigRepository.MODE_VPN)
            val proxyHost by repository.proxyHost.collectAsState(initial = ConfigRepository.DEFAULT_PROXY_HOST)
            val proxyPort by repository.proxyPort.collectAsState(initial = ConfigRepository.DEFAULT_PROXY_PORT)
            val filterMode by repository.filterMode.collectAsState(initial = ConfigRepository.FILTER_MODE_NONE)
            val whitelistPackages by repository.whitelistPackages.collectAsState(initial = emptySet())
            val autoExcludedPackages by repository.autoExcludedPackages.collectAsState(initial = emptySet())

            val failedState = vpnUiState as? VpnUiState.Failed
            val failedReason = failedState?.reason
            var lastFailedReason by remember { mutableStateOf("") }
            var lastFailedMode by remember { mutableStateOf<String?>(null) }
            if (failedState != null) {
                lastFailedReason = failedState.reason
                lastFailedMode = failedState.mode ?: savedRunMode
            }

            // 1. Hero: the entire block is one big connect button
            DashboardHeroCard(
                vpnUiState = vpnUiState,
                onToggle = { viewModel.toggleVpn(context) }
            )

            // 1b. Inline failure banner directly below the hero button
            AnimatedVisibility(
                visible = failedReason != null,
                enter = fadeIn(
                    tween(SnirectMotion.MEDIUM_DURATION_MILLIS, easing = SnirectMotion.EnterEasing)
                ) + expandVertically(
                    tween(SnirectMotion.MEDIUM_DURATION_MILLIS, easing = SnirectMotion.EnterEasing)
                ),
                exit = fadeOut(
                    tween(SnirectMotion.EXIT_DURATION_MILLIS)
                ) + shrinkVertically(
                    tween(SnirectMotion.EXIT_DURATION_MILLIS)
                )
            ) {
                VpnErrorBannerCard(
                    reason = lastFailedReason,
                    failedMode = lastFailedMode,
                    onDiagnostics = { navController.navigate("diagnostics") },
                    onRetry = { viewModel.toggleVpn(context) },
                    onViewLogs = { navController.navigate("logs") },
                    onDismiss = { viewModel.dismissVpnError() }
                )
            }

            // 1c. Compact status summary card: active mode, live uptime, and proxy endpoint / filter mode
            val effectiveMode = activeMode ?: savedRunMode
            val proxyEndpoint = SettingsValidator.formatProxyEndpoint(proxyHost, proxyPort)
            val proxyCopiedToast = stringResource(R.string.toast_proxy_address_copied, proxyEndpoint)
            HomeStatusSummaryCard(
                runMode = effectiveMode,
                proxyEndpoint = proxyEndpoint,
                isVpnRunning = vpnUiState is VpnUiState.Running,
                sessionStartElapsedMs = sessionStartElapsedMs,
                filterMode = filterMode,
                whitelistPackages = whitelistPackages,
                autoExcludedPackages = autoExcludedPackages,
                onCopyProxyEndpoint = { endpoint ->
                    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    clipboard?.setPrimaryClip(ClipData.newPlainText("Snirect Proxy", endpoint))
                    Toast.makeText(
                        context,
                        proxyCopiedToast,
                        Toast.LENGTH_SHORT
                    ).show()
                },
                onOpenAppFilter = { navController.navigate("app_whitelist") }
            )

            // 2. Secondary Card: CA Certificate Status
            CaCertificateCard(
                isInstalled = isCertInstalled,
                onFixNow = {
                    navController.navigate("help")
                }
            )

            // 3. Footer Version — informational only (e.g. "v0.2.2"; dev builds
            // carry their own -N-g<hash> suffix). Updates live in Settings → About.
            Text(
                text = BuildConfig.VERSION_NAME,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = SnirectSpacing.medium, bottom = SnirectSpacing.large),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.outline,
                textAlign = TextAlign.Center
            )
        }
    }
}

/** Distinct visual states of the hero toggle button. */
private enum class HeroButtonState { Connect, Starting, Disconnect, Stopping }

@Composable
private fun DashboardHeroCard(vpnUiState: VpnUiState, onToggle: () -> Unit) {
    val buttonState = when (vpnUiState) {
        VpnUiState.Disconnected,
        is VpnUiState.Failed -> HeroButtonState.Connect

        VpnUiState.Starting -> HeroButtonState.Starting

        VpnUiState.Running -> HeroButtonState.Disconnect

        VpnUiState.Stopping -> HeroButtonState.Stopping
    }
    val enabled = buttonState != HeroButtonState.Stopping

    val buttonContentColor = when (buttonState) {
        HeroButtonState.Disconnect -> MaterialTheme.colorScheme.onError

        HeroButtonState.Connect,
        HeroButtonState.Starting -> MaterialTheme.colorScheme.onPrimary

        HeroButtonState.Stopping -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    val buttonContainer by animateColorAsState(
        targetValue = when (buttonState) {
            HeroButtonState.Disconnect -> MaterialTheme.colorScheme.error

            HeroButtonState.Connect,
            HeroButtonState.Starting -> MaterialTheme.colorScheme.primary

            HeroButtonState.Stopping -> MaterialTheme.colorScheme.surfaceContainer
        },
        animationSpec = tween(SnirectMotion.MEDIUM_DURATION_MILLIS),
        label = "heroButtonContainer"
    )
    val buttonInteraction = remember { MutableInteractionSource() }

    // The hero block IS the button — fixed 80.dp height prevents layout jumps across states.
    Button(
        onClick = onToggle,
        enabled = enabled,
        shape = RoundedCornerShape(24.dp),
        interactionSource = buttonInteraction,
        colors = ButtonDefaults.buttonColors(
            containerColor = buttonContainer,
            contentColor = buttonContentColor,
            disabledContainerColor = MaterialTheme.colorScheme.surfaceContainer,
            disabledContentColor = MaterialTheme.colorScheme.onSurfaceVariant
        ),
        modifier = Modifier
            .fillMaxWidth()
            .height(80.dp)
            .pressScale(interactionSource = buttonInteraction)
    ) {
        AnimatedContent(
            targetState = buttonState,
            transitionSpec = {
                val enter = fadeIn(
                    tween(SnirectMotion.SMALL_DURATION_MILLIS, easing = SnirectMotion.EnterEasing)
                ) + scaleIn(
                    initialScale = 0.95f,
                    animationSpec = tween(SnirectMotion.MEDIUM_DURATION_MILLIS, easing = SnirectMotion.EnterEasing)
                )
                enter togetherWith fadeOut(tween(SnirectMotion.EXIT_DURATION_MILLIS))
            },
            label = "heroButtonContent"
        ) { state ->
            // Full-width + Center: keeps the label dead-center in every state,
            // including the frames where AnimatedContent still holds both the
            // old and new (differently sized) contents.
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(14.dp, Alignment.CenterHorizontally)
            ) {
                when (state) {
                    HeroButtonState.Starting,
                    HeroButtonState.Stopping -> {
                        CircularProgressIndicator(
                            modifier = Modifier.size(24.dp),
                            strokeWidth = 2.5.dp,
                            color = LocalContentColor.current
                        )
                    }

                    HeroButtonState.Connect,
                    HeroButtonState.Disconnect -> {
                        Icon(
                            imageVector = Icons.Outlined.PowerSettingsNew,
                            contentDescription = null,
                            modifier = Modifier.size(28.dp)
                        )
                    }
                }
                Text(
                    text = when (state) {
                        HeroButtonState.Disconnect -> stringResource(R.string.action_disconnect)
                        HeroButtonState.Connect -> stringResource(R.string.action_connect)
                        HeroButtonState.Starting -> stringResource(R.string.vpn_status_starting)
                        HeroButtonState.Stopping -> stringResource(R.string.vpn_status_stopping)
                    },
                    style = MaterialTheme.typography.headlineMedium,
                    fontWeight = FontWeight.Medium
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun VpnErrorBannerCard(
    reason: String,
    failedMode: String?,
    onDiagnostics: () -> Unit,
    onRetry: () -> Unit,
    onViewLogs: () -> Unit,
    onDismiss: () -> Unit
) {
    val errorTitleRes = if (failedMode == ConfigRepository.MODE_PROXY) {
        R.string.proxy_error_title
    } else {
        R.string.vpn_error_title
    }
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.errorContainer,
        contentColor = MaterialTheme.colorScheme.onErrorContainer
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.Top,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Icon(
                    imageVector = Icons.Outlined.WarningAmber,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error,
                    modifier = Modifier
                        .padding(top = 2.dp)
                        .size(24.dp)
                )
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    Text(
                        text = stringResource(errorTitleRes),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onErrorContainer
                    )
                    if (reason.isNotBlank()) {
                        Text(
                            text = reason,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onErrorContainer
                        )
                    }
                }
                IconButton(
                    onClick = onDismiss,
                    modifier = Modifier.size(48.dp)
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Close,
                        contentDescription = stringResource(R.string.action_dismiss_error),
                        tint = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }

            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                verticalArrangement = Arrangement.spacedBy(8.dp),
                itemVerticalAlignment = Alignment.CenterVertically
            ) {
                TextButton(
                    onClick = onDiagnostics,
                    colors = ButtonDefaults.textButtonColors(
                        contentColor = MaterialTheme.colorScheme.onErrorContainer
                    )
                ) {
                    Text(
                        text = stringResource(R.string.diagnostics_title),
                        style = MaterialTheme.typography.labelLarge
                    )
                }
                TextButton(
                    onClick = onViewLogs,
                    colors = ButtonDefaults.textButtonColors(
                        contentColor = MaterialTheme.colorScheme.onErrorContainer
                    )
                ) {
                    Text(
                        text = stringResource(R.string.action_view_logs),
                        style = MaterialTheme.typography.labelLarge
                    )
                }
                Button(
                    onClick = onRetry,
                    shape = CircleShape,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError
                    ),
                    contentPadding = PaddingValues(horizontal = 20.dp, vertical = 8.dp)
                ) {
                    Text(
                        text = stringResource(R.string.action_retry),
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            }
        }
    }
}

@Composable
private fun CaCertificateCard(isInstalled: Boolean?, onFixNow: () -> Unit) {
    val iconColor = when (isInstalled) {
        true -> MaterialTheme.colorScheme.tertiaryContainer
        false -> MaterialTheme.colorScheme.errorContainer
        null -> MaterialTheme.colorScheme.surfaceContainerHighest
    }
    val statusText = when (isInstalled) {
        true -> stringResource(R.string.cert_installed_trusted)
        false -> stringResource(R.string.action_required)
        null -> stringResource(R.string.cert_checking)
    }
    val statusColor = when (isInstalled) {
        true -> MaterialTheme.colorScheme.tertiary
        false -> MaterialTheme.colorScheme.error
        null -> MaterialTheme.colorScheme.onSurfaceVariant
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(16.dp),
                modifier = Modifier.weight(1f)
            ) {
                Surface(
                    shape = CircleShape,
                    color = iconColor,
                    modifier = Modifier.size(44.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        if (isInstalled == null) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        } else {
                            Icon(
                                imageVector = if (isInstalled) {
                                    Icons.Outlined.CheckCircle
                                } else {
                                    Icons.Outlined.WarningAmber
                                },
                                contentDescription = null,
                                tint = if (isInstalled) {
                                    MaterialTheme.colorScheme.onTertiaryContainer
                                } else {
                                    MaterialTheme.colorScheme.onErrorContainer
                                },
                                modifier = Modifier.size(24.dp)
                            )
                        }
                    }
                }

                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = stringResource(R.string.ca_certificate),
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = statusText,
                        style = MaterialTheme.typography.bodyMedium,
                        color = statusColor
                    )
                    if (isInstalled == true) {
                        Text(
                            text = stringResource(R.string.cert_installed_trusted_scope),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            if (isInstalled == false) {
                OutlinedButton(
                    onClick = onFixNow,
                    shape = CircleShape,
                    border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.primary),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp)
                ) {
                    Text(
                        text = stringResource(R.string.action_fix_now),
                        style = MaterialTheme.typography.labelMedium
                    )
                }
            }
        }
    }
}

@Composable
private fun HomeStatusSummaryCard(
    runMode: String,
    proxyEndpoint: String,
    isVpnRunning: Boolean,
    sessionStartElapsedMs: Long?,
    filterMode: Int,
    whitelistPackages: Set<String>,
    autoExcludedPackages: Set<String>,
    onCopyProxyEndpoint: (String) -> Unit,
    onOpenAppFilter: () -> Unit
) {
    val isProxyMode = runMode == ConfigRepository.MODE_PROXY
    val modeLabel = if (isProxyMode) {
        stringResource(R.string.option_mode_proxy)
    } else {
        stringResource(R.string.option_mode_vpn)
    }
    val effectiveCount = remember(whitelistPackages, autoExcludedPackages) {
        effectiveWhitelistCount(whitelistPackages, autoExcludedPackages)
    }
    val whitelistFallback = filterMode == ConfigRepository.FILTER_MODE_WHITELIST && effectiveCount == 0
    val baseFilterSummary = when {
        whitelistFallback -> stringResource(R.string.home_filter_summary_whitelist_fallback)

        filterMode == ConfigRepository.FILTER_MODE_WHITELIST -> stringResource(
            R.string.home_filter_summary_whitelist,
            effectiveCount
        )

        filterMode == ConfigRepository.FILTER_MODE_BLACKLIST -> stringResource(
            R.string.home_filter_summary_blacklist,
            whitelistPackages.size
        )

        else -> stringResource(R.string.option_filter_none)
    }
    val filterSummary = if (autoExcludedPackages.isNotEmpty()) {
        baseFilterSummary + stringResource(R.string.home_filter_auto_excluded_suffix, autoExcludedPackages.size)
    } else {
        baseFilterSummary
    }
    val warningTextColor = if (isSystemInDarkTheme()) SnirectWarningSoft else SnirectOnWarning

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = stringResource(R.string.home_status_mode),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = modeLabel,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = stringResource(R.string.home_status_uptime),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                SessionUptimeText(
                    isVpnRunning = isVpnRunning,
                    sessionStartElapsedMs = sessionStartElapsedMs
                )
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

            if (isProxyMode) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onCopyProxyEndpoint(proxyEndpoint) }
                        .defaultMinSize(minHeight = 48.dp)
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = stringResource(R.string.home_status_proxy_address),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = proxyEndpoint,
                        style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.primary,
                        textAlign = TextAlign.End,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Icon(
                        imageVector = Icons.Outlined.ContentCopy,
                        contentDescription = stringResource(R.string.action_copy_proxy_address),
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(18.dp)
                    )
                }
            } else {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(onClick = onOpenAppFilter)
                        .defaultMinSize(minHeight = 48.dp)
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = stringResource(R.string.home_status_filter_mode),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = filterSummary,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = if (whitelistFallback) FontWeight.SemiBold else FontWeight.Medium,
                        color = if (whitelistFallback) warningTextColor else MaterialTheme.colorScheme.onSurface,
                        textAlign = TextAlign.End,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun SessionUptimeText(isVpnRunning: Boolean, sessionStartElapsedMs: Long?) {
    val lifecycleOwner = LocalLifecycleOwner.current
    var uptimeElapsedMs by remember(isVpnRunning, sessionStartElapsedMs) {
        mutableStateOf(
            if (isVpnRunning && sessionStartElapsedMs != null) {
                (SystemClock.elapsedRealtime() - sessionStartElapsedMs).coerceAtLeast(0L)
            } else {
                null
            }
        )
    }

    LaunchedEffect(lifecycleOwner, isVpnRunning, sessionStartElapsedMs) {
        if (!isVpnRunning || sessionStartElapsedMs == null) {
            uptimeElapsedMs = null
            return@LaunchedEffect
        }
        collectSessionUptimeTicks(
            lifecycle = lifecycleOwner.lifecycle,
            sessionStartElapsedMs = sessionStartElapsedMs,
            onTick = { uptimeElapsedMs = it }
        )
    }

    Text(
        text = uptimeElapsedMs?.let(::formatSessionUptime) ?: "—",
        style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
        fontWeight = FontWeight.Medium,
        color = if (uptimeElapsedMs != null) {
            MaterialTheme.colorScheme.primary
        } else {
            MaterialTheme.colorScheme.onSurfaceVariant
        }
    )
}

internal suspend fun collectSessionUptimeTicks(
    lifecycle: Lifecycle,
    sessionStartElapsedMs: Long,
    elapsedRealtimeProvider: () -> Long = SystemClock::elapsedRealtime,
    tickIntervalMs: Long = 1_000L,
    onTick: (Long) -> Unit
) {
    lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
        while (true) {
            onTick((elapsedRealtimeProvider() - sessionStartElapsedMs).coerceAtLeast(0L))
            delay(tickIntervalMs)
        }
    }
}

internal fun formatSessionUptime(elapsedMs: Long): String {
    val totalSeconds = elapsedMs.coerceAtLeast(0L) / 1_000L
    val hours = totalSeconds / 3_600L
    val minutes = (totalSeconds % 3_600L) / 60L
    val seconds = totalSeconds % 60L
    return if (hours > 0L) {
        String.format(Locale.US, "%d:%02d:%02d", hours, minutes, seconds)
    } else {
        String.format(Locale.US, "%02d:%02d", minutes, seconds)
    }
}

internal fun effectiveWhitelistCount(whitelistPackages: Set<String>, autoExcludedPackages: Set<String>): Int =
    whitelistPackages.count { it !in autoExcludedPackages }

internal fun isWhitelistGlobalFallback(
    filterMode: Int,
    whitelistPackages: Set<String>,
    autoExcludedPackages: Set<String>
): Boolean = filterMode == ConfigRepository.FILTER_MODE_WHITELIST &&
    effectiveWhitelistCount(whitelistPackages, autoExcludedPackages) == 0

internal fun shouldAutoStartVpn(
    activateOnStartup: Boolean,
    isCertInstalled: Boolean?,
    skipCertCheck: Boolean,
    vpnUiState: VpnUiState
): Boolean {
    if (!activateOnStartup) return false
    if (isCertInstalled == null) return false
    if (!isCertInstalled && !skipCertCheck) return false
    return vpnUiState is VpnUiState.Disconnected
}
