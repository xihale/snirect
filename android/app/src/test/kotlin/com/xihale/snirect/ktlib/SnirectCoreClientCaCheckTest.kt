package com.xihale.snirect.ktlib

import java.io.InputStream
import java.io.OutputStream
import java.security.Key
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.KeyStoreSpi
import java.security.PublicKey
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import javax.security.auth.x500.X500Principal
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`

class SnirectCoreClientCaCheckTest {

    @Test
    fun directLookupHit_returnsTrueWithoutEnumeratingOrReadingAliases() {
        val caCert = mockCert(subject = "CN=Snirect Root CA", issuer = "CN=Snirect Root CA", key = generatePublicKey())
        val systemCert = mockCert(subject = "CN=System Root", issuer = "CN=System Root", key = generatePublicKey())
        val spi = RecordingKeyStoreSpi(
            entries = linkedMapOf(
                "system:root1" to systemCert,
                "system:root2" to systemCert,
                "user:snirect" to caCert
            ),
            directAliasLookup = { cert -> if (cert == caCert) "user:snirect" else null }
        )

        val installed = SnirectCoreBridge.isCaCertificateInstalledInKeyStore(caCert, RecordingKeyStore(spi))

        assertTrue(installed)
        assertEquals(1, spi.getCertificateAliasCalls.size)
        assertEquals(0, spi.aliasesCalls)
        assertTrue(spi.getCertificateCalls.isEmpty())
    }

    @Test
    fun directLookupHitInSystemStore_matchesRootedInstallInO1() {
        val caCert = mockCert(subject = "CN=Snirect Root CA", issuer = "CN=Snirect Root CA", key = generatePublicKey())
        val spi = RecordingKeyStoreSpi(
            entries = linkedMapOf("system:snirect" to caCert),
            directAliasLookup = { cert -> if (cert == caCert) "system:snirect" else null }
        )

        val installed = SnirectCoreBridge.isCaCertificateInstalledInKeyStore(caCert, RecordingKeyStore(spi))

        assertTrue(installed)
        assertEquals(1, spi.getCertificateAliasCalls.size)
        assertEquals(0, spi.aliasesCalls)
        assertTrue(spi.getCertificateCalls.isEmpty())
    }

    @Test
    fun fallbackScan_matchesUserAliasAndNeverReadsSystemAliases() {
        val caKey = generatePublicKey()
        val caCert = mockCert(subject = "CN=Snirect Root CA", issuer = "CN=Snirect Root CA", key = caKey)
        val installedUserCert = mockCert(subject = "CN=Snirect Root CA", issuer = "CN=Snirect Root CA", key = caKey)
        val otherCert = mockCert(subject = "CN=Other CA", issuer = "CN=Other CA", key = generatePublicKey())
        val spi = RecordingKeyStoreSpi(
            entries = linkedMapOf(
                "system:root1" to otherCert,
                "system:root2" to otherCert,
                "user:other" to otherCert,
                "user:snirect" to installedUserCert,
                "system:root3" to otherCert
            ),
            directAliasLookup = { null }
        )

        val installed = SnirectCoreBridge.isCaCertificateInstalledInKeyStore(caCert, RecordingKeyStore(spi))

        assertTrue(installed)
        assertEquals(1, spi.getCertificateAliasCalls.size)
        assertEquals(1, spi.aliasesCalls)
        assertEquals(listOf("user:other", "user:snirect"), spi.getCertificateCalls)
    }

    @Test
    fun notInstalled_returnsFalseWithoutReadingAnySystemAliases() {
        val caCert = mockCert(subject = "CN=Snirect Root CA", issuer = "CN=Snirect Root CA", key = generatePublicKey())
        val otherCert = mockCert(subject = "CN=Other CA", issuer = "CN=Other CA", key = generatePublicKey())
        val spi = RecordingKeyStoreSpi(
            entries = linkedMapOf(
                "system:root1" to otherCert,
                "system:root2" to otherCert,
                "user:other" to otherCert,
                "system:root3" to otherCert
            ),
            directAliasLookup = { null }
        )

        val installed = SnirectCoreBridge.isCaCertificateInstalledInKeyStore(caCert, RecordingKeyStore(spi))

        assertFalse(installed)
        assertEquals(1, spi.getCertificateAliasCalls.size)
        assertEquals(1, spi.aliasesCalls)
        assertEquals(listOf("user:other"), spi.getCertificateCalls)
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

    private class RecordingKeyStore(spi: RecordingKeyStoreSpi) : KeyStore(spi, null, "AndroidCAStore") {
        init {
            load(null)
        }
    }

    private class RecordingKeyStoreSpi(
        private val entries: Map<String, Certificate>,
        private val directAliasLookup: (Certificate) -> String?
    ) : KeyStoreSpi() {
        val getCertificateAliasCalls = mutableListOf<Certificate>()
        var aliasesCalls = 0
            private set
        val getCertificateCalls = mutableListOf<String>()

        override fun engineGetKey(alias: String?, password: CharArray?): Key? = null

        override fun engineGetCertificateChain(alias: String?): Array<Certificate>? = null

        override fun engineGetCertificate(alias: String?): Certificate? {
            if (alias != null) {
                getCertificateCalls.add(alias)
            }
            return entries[alias]
        }

        override fun engineGetCreationDate(alias: String?): Date = Date(0)

        override fun engineSetKeyEntry(
            alias: String?,
            key: Key?,
            password: CharArray?,
            chain: Array<out Certificate>?
        ) = Unit

        override fun engineSetKeyEntry(alias: String?, key: ByteArray?, chain: Array<out Certificate>?) = Unit

        override fun engineSetCertificateEntry(alias: String?, cert: Certificate?) = Unit

        override fun engineDeleteEntry(alias: String?) = Unit

        override fun engineAliases(): Enumeration<String> {
            aliasesCalls++
            return Collections.enumeration(entries.keys)
        }

        override fun engineContainsAlias(alias: String?): Boolean = entries.containsKey(alias)

        override fun engineSize(): Int = entries.size

        override fun engineIsKeyEntry(alias: String?): Boolean = false

        override fun engineIsCertificateEntry(alias: String?): Boolean = entries.containsKey(alias)

        override fun engineGetCertificateAlias(cert: Certificate?): String? {
            if (cert != null) {
                getCertificateAliasCalls.add(cert)
                return directAliasLookup(cert)
            }
            return null
        }

        override fun engineStore(stream: OutputStream?, password: CharArray?) = Unit

        override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
    }
}
