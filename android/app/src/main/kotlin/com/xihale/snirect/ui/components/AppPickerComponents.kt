package com.xihale.snirect.ui.components

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.xihale.snirect.ui.screens.AppItem
import com.xihale.snirect.ui.screens.InstalledAppsCache

@Immutable
data class InstalledAppsState(
    val allApps: List<AppItem>,
    val browserPackages: Set<String>,
    val isLoading: Boolean,
    val canQueryPackages: Boolean
)

@Composable
fun rememberInstalledAppsState(includeSystemApps: Boolean = true): InstalledAppsState {
    val context = LocalContext.current
    val cached = InstalledAppsCache.peek()
    var allApps by remember { mutableStateOf(cached?.apps ?: emptyList()) }
    var browserPackages by remember { mutableStateOf(cached?.browserPackages ?: emptySet()) }
    var isLoading by remember { mutableStateOf(cached == null) }

    // Permission first, list second: QUERY_ALL_PACKAGES is an install-time
    // (normal) permission — no runtime dialog exists for it. If it is somehow
    // missing we show a notice instead of silently loading a partial list.
    var canQueryPackages by remember {
        mutableStateOf(canQueryAllPackages(context))
    }

    // Re-check on every ON_RESUME: some ROMs expose QUERY_ALL_PACKAGES as a
    // toggle in system settings. Without this the screen would keep showing
    // the no-permission state after the user grants it there, until they
    // manually left and re-entered this screen.
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event != Lifecycle.Event.ON_RESUME) return@LifecycleEventObserver
            canQueryPackages = canQueryAllPackages(context)
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    LaunchedEffect(canQueryPackages, includeSystemApps) {
        if (!canQueryPackages) {
            allApps = emptyList()
            isLoading = false
            return@LaunchedEffect
        }
        val snap = InstalledAppsCache.load(context, includeSystemApps = includeSystemApps)
        allApps = snap.apps
        browserPackages = snap.browserPackages
        isLoading = false
    }

    return InstalledAppsState(
        allApps = allApps,
        browserPackages = browserPackages,
        isLoading = isLoading,
        canQueryPackages = canQueryPackages
    )
}

@Composable
fun AppIcon(
    packageName: String,
    contentDescription: String?,
    modifier: Modifier = Modifier,
    containerSize: Dp = 44.dp,
    cornerRadius: Dp = 12.dp,
    containerColor: Color = MaterialTheme.colorScheme.surfaceContainerHigh,
    imageSize: Dp = 32.dp,
    fallbackIconSize: Dp = 24.dp
) {
    val context = LocalContext.current
    val icon by produceState<ImageBitmap?>(
        initialValue = InstalledAppsCache.peekIcon(packageName),
        key1 = packageName
    ) {
        if (value == null) {
            value = InstalledAppsCache.loadIcon(context, packageName)
        }
    }

    Surface(
        shape = RoundedCornerShape(cornerRadius),
        color = containerColor,
        modifier = modifier.size(containerSize)
    ) {
        Box(contentAlignment = Alignment.Center) {
            val resolvedIcon = icon
            if (resolvedIcon != null) {
                Image(
                    bitmap = resolvedIcon,
                    contentDescription = contentDescription,
                    modifier = Modifier.size(imageSize)
                )
            } else {
                Icon(
                    imageVector = Icons.Outlined.Apps,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.secondary,
                    modifier = Modifier.size(fallbackIconSize)
                )
            }
        }
    }
}

private fun canQueryAllPackages(context: Context): Boolean = Build.VERSION.SDK_INT < Build.VERSION_CODES.R ||
    ContextCompat.checkSelfPermission(
        context,
        Manifest.permission.QUERY_ALL_PACKAGES
    ) == PackageManager.PERMISSION_GRANTED
