package com.xihale.snirect.ui.components

import android.content.Intent
import android.net.VpnService
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xihale.snirect.MainActivity
import com.xihale.snirect.R
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.service.SnirectServiceController
import com.xihale.snirect.service.VpnStartHandoff
import com.xihale.snirect.service.VpnStatusManager
import com.xihale.snirect.service.VpnUiState
import com.xihale.snirect.ui.theme.SnirectMotion
import com.xihale.snirect.ui.theme.SnirectOnWarning
import com.xihale.snirect.ui.theme.SnirectWarning
import com.xihale.snirect.ui.theme.SnirectWarningContainer
import com.xihale.snirect.ui.theme.SnirectWarningSoft
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

@Composable
fun SettingsGroup(title: String, modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Surface(
        modifier = modifier
            .fillMaxWidth()
            // Rows can be added/removed (e.g. DNS servers); the card resizes
            // smoothly instead of jumping. Static groups are unaffected.
            .animateContentSize(
                animationSpec = tween(
                    SnirectMotion.CONTENT_DURATION_MILLIS,
                    easing = SnirectMotion.EnterEasing
                )
            ),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                // Clip row ripples to the card's rounded corners — M3
                // Surface does not clip its content, so without this the
                // first/last tile highlight pokes out as a hard rectangle.
                .clip(MaterialTheme.shapes.medium)
        ) {
            Text(
                text = title.uppercase(),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary,
                letterSpacing = 1.2.sp,
                modifier = Modifier.padding(start = 16.dp, top = 16.dp, end = 16.dp, bottom = 8.dp)
            )
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    // Clip row ripples to the card's rounded corners —
                    // without this the first/last tile highlight pokes out
                    // as a hard rectangle.
                    .clip(MaterialTheme.shapes.medium),
                content = content
            )
        }
    }
}

@Composable
fun SettingsTile(
    icon: ImageVector,
    title: String,
    subtitle: String? = null,
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    showDropdownArrow: Boolean = false,
    showChevron: Boolean = false,
    iconTint: Color? = null,
    trailing: (@Composable (() -> Unit))? = null
) {
    val clickableModifier = if (onClick != null) {
        modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    } else {
        modifier.fillMaxWidth()
    }

    Row(
        modifier = clickableModifier
            .defaultMinSize(minHeight = 56.dp)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = iconTint ?: MaterialTheme.colorScheme.secondary,
            modifier = Modifier.size(24.dp)
        )

        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurface
            )
            if (subtitle != null) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }

        when {
            trailing != null -> trailing()

            showDropdownArrow -> Icon(
                Icons.Default.ArrowDropDown,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant
            )

            showChevron -> Icon(
                Icons.AutoMirrored.Filled.KeyboardArrowRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
fun SettingsRiskGroup(title: String, modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.35f)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(MaterialTheme.shapes.medium)
        ) {
            Row(
                modifier = Modifier.padding(start = 16.dp, top = 16.dp, end = 16.dp, bottom = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Icon(
                    imageVector = Icons.Outlined.WarningAmber,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error,
                    modifier = Modifier.size(16.dp)
                )
                Text(
                    text = title.uppercase(),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.error,
                    letterSpacing = 1.2.sp
                )
            }
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(MaterialTheme.shapes.medium),
                content = content
            )
        }
    }
}

@Composable
fun SettingsRiskTile(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    isRisky: Boolean = checked
) {
    val switchColors = when {
        isRisky && checked -> SwitchDefaults.colors(
            checkedThumbColor = MaterialTheme.colorScheme.onError,
            checkedTrackColor = MaterialTheme.colorScheme.error,
            uncheckedThumbColor = MaterialTheme.colorScheme.outline,
            uncheckedTrackColor = MaterialTheme.colorScheme.surfaceVariant
        )

        isRisky && !checked -> SwitchDefaults.colors(
            uncheckedThumbColor = MaterialTheme.colorScheme.error,
            uncheckedTrackColor = MaterialTheme.colorScheme.errorContainer,
            uncheckedBorderColor = MaterialTheme.colorScheme.error
        )

        else -> SwitchDefaults.colors()
    }

    Row(
        modifier = modifier
            .fillMaxWidth()
            .toggleable(
                value = checked,
                role = Role.Switch,
                onValueChange = onCheckedChange
            )
            .defaultMinSize(minHeight = 56.dp)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodyMedium,
                color = if (isRisky) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = null,
            colors = switchColors
        )
    }
}

internal enum class PendingRestartBannerVariant {
    VPN,
    PROXY,
    MODE_SWITCH
}

internal fun resolvePendingRestartBannerVariant(
    activeMode: String?,
    savedRunMode: String
): PendingRestartBannerVariant = when {
    activeMode != null && activeMode != savedRunMode -> PendingRestartBannerVariant.MODE_SWITCH
    (activeMode ?: savedRunMode) == ConfigRepository.MODE_PROXY -> PendingRestartBannerVariant.PROXY
    else -> PendingRestartBannerVariant.VPN
}

/**
 * Persistent warm-amber banner shown across settings screens when service-scoped
 * configuration changed while the VPN or local proxy is running. Tapping the action
 * button restarts or switches the active service so the user can batch edits and
 * apply them with a single restart.
 */
@Composable
fun PendingVpnRestartBanner(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val repository = remember(context) { ConfigRepository(context.applicationContext) }
    val uiState by VpnStatusManager.uiState.collectAsState()
    val isRunning = uiState is VpnUiState.Running
    val hasPendingChanges by VpnStatusManager.hasPendingChanges.collectAsState()
    val activeMode by VpnStatusManager.activeMode.collectAsState()
    val savedRunMode by repository.runMode.collectAsState(initial = activeMode ?: ConfigRepository.MODE_VPN)
    val bannerVariant = resolvePendingRestartBannerVariant(activeMode, savedRunMode)
    val bannerMessageRes = when (bannerVariant) {
        PendingRestartBannerVariant.VPN -> R.string.vpn_pending_restart_banner
        PendingRestartBannerVariant.PROXY -> R.string.proxy_pending_restart_banner
        PendingRestartBannerVariant.MODE_SWITCH -> R.string.mode_switch_pending_restart_banner
    }
    val actionLabelRes = when (bannerVariant) {
        PendingRestartBannerVariant.VPN -> R.string.action_reconnect

        PendingRestartBannerVariant.PROXY,
        PendingRestartBannerVariant.MODE_SWITCH -> R.string.action_restart
    }
    val isDark = isSystemInDarkTheme()

    val containerColor = if (isDark) SnirectWarning.copy(alpha = 0.22f) else SnirectWarningContainer
    val contentColor = if (isDark) SnirectWarningSoft else SnirectOnWarning
    val iconColor = if (isDark) SnirectWarning else SnirectOnWarning

    AnimatedVisibility(
        visible = isRunning && hasPendingChanges,
        enter =
            expandVertically(tween(SnirectMotion.MEDIUM_DURATION_MILLIS)) +
                fadeIn(tween(SnirectMotion.MEDIUM_DURATION_MILLIS)),
        exit =
            shrinkVertically(tween(SnirectMotion.EXIT_DURATION_MILLIS)) +
                fadeOut(tween(SnirectMotion.EXIT_DURATION_MILLIS)),
        modifier = modifier
    ) {
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            color = containerColor
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Icon(
                    imageVector = Icons.Outlined.Refresh,
                    contentDescription = null,
                    tint = iconColor,
                    modifier = Modifier.size(20.dp)
                )
                Text(
                    text = stringResource(bannerMessageRes),
                    style = MaterialTheme.typography.bodyMedium,
                    color = contentColor,
                    modifier = Modifier.weight(1f)
                )
                Button(
                    onClick = {
                        scope.launch {
                            val savedMode = repository.runMode.first()
                            val currentActiveMode = VpnStatusManager.activeMode.value
                            if (currentActiveMode == null || currentActiveMode == savedMode) {
                                SnirectServiceController.restartServiceForMode(context, savedMode)
                            } else {
                                // Switching between VPN and Proxy while running: stop the active
                                // service cleanly first so two engines never compete.
                                VpnStatusManager.clearPendingChanges()
                                VpnStatusManager.onStopping()
                                SnirectServiceController.stopServiceForMode(context, currentActiveMode)
                                withTimeoutOrNull(5_000L) {
                                    VpnStatusManager.uiState.first {
                                        it is VpnUiState.Disconnected || it is VpnUiState.Failed
                                    }
                                }
                                if (SnirectServiceController.isProxyMode(savedMode)) {
                                    VpnStatusManager.onStarting(ConfigRepository.MODE_PROXY)
                                    SnirectServiceController.startServiceForMode(context, ConfigRepository.MODE_PROXY)
                                } else {
                                    val prepare = VpnService.prepare(context)
                                    if (prepare == null) {
                                        VpnStatusManager.onStarting(ConfigRepository.MODE_VPN)
                                        SnirectServiceController.startServiceForMode(context, ConfigRepository.MODE_VPN)
                                    } else {
                                        val intent = VpnStartHandoff.arm(
                                            Intent(context, MainActivity::class.java).apply {
                                                flags =
                                                    Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                                            }
                                        )
                                        context.startActivity(intent)
                                    }
                                }
                            }
                        }
                    },
                    shape = CircleShape,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.primary,
                        contentColor = MaterialTheme.colorScheme.onPrimary
                    ),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp)
                ) {
                    Text(
                        text = stringResource(actionLabelRes),
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            }
        }
    }
}

/**
 * Compact warm-amber inline warning strip used inside settings groups or headers
 * (e.g., when Allow mode has zero effective apps and falls back to Global mode).
 */
@Composable
fun InlineWarningBanner(message: String, modifier: Modifier = Modifier) {
    val isDark = isSystemInDarkTheme()
    val containerColor = if (isDark) SnirectWarning.copy(alpha = 0.22f) else SnirectWarningContainer
    val contentColor = if (isDark) SnirectWarningSoft else SnirectOnWarning
    val iconColor = if (isDark) SnirectWarning else SnirectOnWarning

    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = containerColor
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(
                imageVector = Icons.Outlined.WarningAmber,
                contentDescription = null,
                tint = iconColor,
                modifier = Modifier.size(18.dp)
            )
            Text(
                text = message,
                style = MaterialTheme.typography.bodySmall,
                color = contentColor
            )
        }
    }
}

/**
 * Settings row that opens Material 3's native ExposedDropdownMenu.
 * Current value stays in the subtitle; the popup is the platform menu.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun <T> SettingsOptionRow(
    icon: ImageVector,
    title: String,
    options: List<Pair<T, String>>,
    selectedKey: T,
    modifier: Modifier = Modifier,
    onSelect: (T) -> Unit
) {
    var expanded by remember { mutableStateOf(false) }
    val currentLabel = options.firstOrNull { it.first == selectedKey }?.second

    SettingsTile(
        icon = icon,
        title = title,
        subtitle = currentLabel,
        modifier = modifier,
        onClick = { expanded = !expanded },
        trailing = {
            // Anchor the popup to the trailing chevron so it opens right-aligned
            // instead of stretching from the start of the full-width row.
            Box {
                ExposedDropdownMenuDefaults.TrailingIcon(expanded = expanded)
                DropdownMenu(
                    expanded = expanded,
                    onDismissRequest = { expanded = false }
                ) {
                    options.forEach { (key, label) ->
                        DropdownMenuItem(
                            text = { Text(label) },
                            onClick = {
                                onSelect(key)
                                expanded = false
                            },
                            trailingIcon = if (key == selectedKey) {
                                {
                                    Icon(
                                        imageVector = Icons.Outlined.Check,
                                        contentDescription = null
                                    )
                                }
                            } else {
                                null
                            }
                        )
                    }
                }
            }
        }
    )
}
