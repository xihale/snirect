package com.xihale.snirect.util

import android.content.Context
import com.xihale.snirect.ktlib.DnsProbeSummary
import com.xihale.snirect.ktlib.SnirectClient
import com.xihale.snirect.ktlib.SnirectEngineConfig

/**
 * Connectivity probe for configured DNS nameservers, backed by the shared Go
 * diagnostic engine (`internal/diag`). Exercises the exact same DoH, DoT, TCP,
 * UDP, bootstrap DNS, and `VpnService.protect` socket paths used by the proxy.
 */
object DnsProbe {
    suspend fun test(context: Context, server: String, bootstrapDns: List<String> = emptyList()): Result<Long> =
        runCatching {
            val cfg = SnirectEngineConfig(
                nameservers = listOf(server),
                bootstrapDns = bootstrapDns
            )
            val summary = SnirectClient.from(context).probeDns(cfg)
            val first = summary.results.firstOrNull()
                ?: error(summary.error.ifBlank { "no probe result returned" })
            if (!first.ok) {
                error(first.error.ifBlank { first.category.ifBlank { "probe failed" } })
            }
            first.durationMs
        }

    suspend fun testAll(
        context: Context,
        servers: List<String>,
        bootstrapDns: List<String> = emptyList()
    ): DnsProbeSummary {
        val cfg = SnirectEngineConfig(
            nameservers = servers,
            bootstrapDns = bootstrapDns
        )
        return SnirectClient.from(context).probeDns(cfg)
    }
}
