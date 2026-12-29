package com.xihale.snirect

import android.app.Application
import android.content.Intent
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.ktlib.SnirectClient
import com.xihale.snirect.ktlib.SnirectCoreBridge
import com.xihale.snirect.service.VpnStatusManager
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.security.auth.x500.X500Principal
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class CaCertCheckTest {

    private lateinit var app: Application

    @Before
    fun setUp() {
        Dispatchers.setMain(Dispatchers.Unconfined)
        app = RuntimeEnvironment.getApplication()
        SnirectClient.resetCaCertInstalledCacheForTest()
        VpnStatusManager.resetForTest()
    }

    @After
    fun tearDown() {
        MainActivity.clientProvider = { SnirectClient.from(it) }
        SnirectClient.resetCaCertInstalledCacheForTest()
        VpnStatusManager.resetForTest()
        Dispatchers.resetMain()
    }

    @Test
    fun userFirstScan_matchesUserAliasWithoutReadingSystemAliases() {
        val caCert = mockCert(subject = "CN=Snirect Root CA", issuer = "CN=Snirect Root CA", key = generatePublicKey())
        val otherCert = mockCert(subject = "CN=Other CA", issuer = "CN=Other CA", key = generatePublicKey())
        val aliases = listOf("system:root1", "system:root2", "user:snirect", "system:root3")
        val inspected = mutableListOf<String>()

        val installed = SnirectCoreBridge.isCaCertificateInstalledInKeyStore(
            caCertificate = caCert,
            aliases = aliases,
            certificateForAlias = { alias ->
                inspected.add(alias)
                if (alias == "user:snirect") caCert else otherCert
            }
        )

        assertTrue(installed)
        assertEquals(listOf("user:snirect"), inspected)
    }

    @Test
    fun userFirstScan_fallsBackToSystemAliasesWhenUserAliasesDoNotMatch() {
        val caCert = mockCert(subject = "CN=Snirect Root CA", issuer = "CN=Snirect Root CA", key = generatePublicKey())
        val otherCert = mockCert(subject = "CN=Other CA", issuer = "CN=Other CA", key = generatePublicKey())
        val aliases = listOf("system:other", "user:other", "system:snirect")
        val inspected = mutableListOf<String>()

        val installed = SnirectCoreBridge.isCaCertificateInstalledInKeyStore(
            caCertificate = caCert,
            aliases = aliases,
            certificateForAlias = { alias ->
                inspected.add(alias)
                if (alias == "system:snirect") caCert else otherCert
            }
        )

        assertTrue(installed)
        assertEquals(listOf("user:other", "system:other", "system:snirect"), inspected)
    }

    @Test
    fun clientCache_cachesPositiveResultOnlyAndHonorsForceRefresh() = runBlocking {
        val calls = AtomicInteger(0)
        val installedFlag = AtomicBoolean(false)
        val clientA = SnirectClient.createForTest(
            dataDir = "/tmp/snirect-test-cache",
            callbackDispatcher = Dispatchers.Unconfined,
            caCertInstalledProvider = {
                calls.incrementAndGet()
                installedFlag.get()
            }
        )
        val clientB = SnirectClient.createForTest(
            dataDir = "/tmp/snirect-test-cache",
            callbackDispatcher = Dispatchers.Unconfined,
            caCertInstalledProvider = {
                calls.incrementAndGet()
                installedFlag.get()
            }
        )

        // Negative results must not be cached.
        assertFalse(clientA.isCaCertificateInstalled())
        assertFalse(clientA.isCaCertificateInstalled())
        assertEquals(2, calls.get())

        // Positive result is cached across calls and clients sharing the same dataDir.
        installedFlag.set(true)
        assertTrue(clientA.isCaCertificateInstalled())
        assertTrue(clientA.isCaCertificateInstalled())
        assertTrue(clientB.isCaCertificateInstalled())
        assertEquals(3, calls.get())

        // forceRefresh bypasses the positive cache.
        assertTrue(clientA.isCaCertificateInstalled(forceRefresh = true))
        assertEquals(4, calls.get())

        // A forced refresh that observes removal invalidates the cache.
        installedFlag.set(false)
        assertFalse(clientA.isCaCertificateInstalled(forceRefresh = true))
        assertEquals(5, calls.get())
        assertFalse(clientA.isCaCertificateInstalled())
        assertEquals(6, calls.get())
    }

    @Test
    fun mainViewModel_deduplicatesInitEnsureAndConcurrentScans() = runBlocking {
        val calls = AtomicInteger(0)
        val scanStarted = CountDownLatch(1)
        val allowFinish = CountDownLatch(1)
        val client = SnirectClient.createForTest(
            dataDir = "/tmp/snirect-test-vm",
            callbackDispatcher = Dispatchers.Unconfined,
            caCertInstalledProvider = {
                val count = calls.incrementAndGet()
                if (count == 1) {
                    scanStarted.countDown()
                    assertTrue(allowFinish.await(5, TimeUnit.SECONDS))
                }
                true
            }
        )
        MainActivity.clientProvider = { client }

        val gateway = object : PermissionGateway {
            override fun launchVpnConsent(intent: Intent) = Unit
            override fun launchNotificationPermission() = Unit
        }
        val viewModel = MainViewModel(app, ConfigRepository(app), gateway)

        assertTrue(scanStarted.await(5, TimeUnit.SECONDS))

        // HomeScreen's ensureCertStatus and concurrent scanCertStatus calls must share the in-flight scan.
        viewModel.ensureCertStatus()
        val concurrentA = async(Dispatchers.Default) { viewModel.scanCertStatus() }
        val concurrentB = async(Dispatchers.Default) { viewModel.scanCertStatus() }

        allowFinish.countDown()

        assertTrue(concurrentA.await())
        assertTrue(concurrentB.await())
        assertEquals(true, viewModel.isCertInstalled)
        assertEquals(1, calls.get())

        // Subsequent ensureCertStatus is a no-op once isCertInstalled is populated.
        viewModel.ensureCertStatus()
        assertEquals(1, calls.get())

        // Explicit forceRefresh bypasses the positive cache and performs a fresh scan.
        assertTrue(viewModel.scanCertStatus(forceRefresh = true))
        assertEquals(2, calls.get())
    }

    private fun generatePublicKey(): PublicKey =
        KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair().public

    private fun mockCert(subject: String, issuer: String, key: PublicKey): X509Certificate {
        val cert = mock(X509Certificate::class.java)
        `when`(cert.subjectX500Principal).thenReturn(X500Principal(subject))
        `when`(cert.issuerX500Principal).thenReturn(X500Principal(issuer))
        `when`(cert.publicKey).thenReturn(key)
        return cert
    }
}
