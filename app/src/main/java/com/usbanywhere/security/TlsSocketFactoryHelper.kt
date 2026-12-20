package com.usbanywhere.security

import java.net.Socket
import java.security.AlgorithmParameters
import java.security.MessageDigest
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509TrustManager

internal data class ServerIdentity(val key: PrivateKey, val certificate: X509Certificate) {
    val pin = TlsSocketFactoryHelper.computeCertSha256(certificate)
}

/** Feature-local TLS only. No system CA, hostname, legacy token or IP substitutes for a pin. */
internal object TlsSocketFactoryHelper {
    const val TLS_PORT = 3243
    const val PROTOCOL = "TLSv1.3"
    const val CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
    const val SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
    private val hex = Regex("[0-9A-Fa-f]{64}")
    private val p256 by lazy {
        AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java)
    }

    fun normalize(input: String): String? =
        input.filterNot { it == ':' || it == ' ' }.takeIf(hex::matches)?.lowercase()

    fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()

    fun computeCertSha256(cert: X509Certificate) = sha256(cert.encoded)

    fun verify(leaf: X509Certificate, pin: String, role: String) {
        val expected = normalize(pin) ?: throw CertificateException("Invalid pin")
        val params = (leaf.publicKey as? ECPublicKey)?.params
        if (!MessageDigest.isEqual(expected.hexToByteArray(), MessageDigest.getInstance("SHA-256").digest(leaf.encoded)) ||
            params == null || params.curve != p256.curve || params.generator != p256.generator ||
            params.order != p256.order || params.cofactor != p256.cofactor ||
            leaf.sigAlgOID != "1.2.840.10045.4.3.2" || leaf.subjectX500Principal != leaf.issuerX500Principal ||
            leaf.basicConstraints >= 0 || leaf.extendedKeyUsage != listOf(role) ||
            leaf.keyUsage?.firstOrNull() == false || leaf.hasUnsupportedCriticalExtension()
        ) throw CertificateException("Unexpected peer identity or role")
        leaf.checkValidity()
        leaf.verify(leaf.publicKey)
    }

    // An empty CA hint lets Schannel offer the explicitly selected self-signed PC leaf.
    private class PcTrust(val pin: String) : X509TrustManager {
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) {
            throw CertificateException("Server-only context")
        }
        override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) {
            verify(chain.singleOrNull() ?: throw CertificateException("Expected one PC leaf"), pin, CLIENT_AUTH)
        }
    }

    // Expose only this alias, including to Android Conscrypt's SSLEngine.
    private class ServerKey(val identity: ServerIdentity) : X509ExtendedKeyManager() {
        override fun chooseClientAlias(types: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?) = null
        override fun getClientAliases(type: String?, issuers: Array<out Principal>?) = null
        override fun getServerAliases(type: String?, issuers: Array<out Principal>?) =
            if (type == "EC") arrayOf("phone") else null
        override fun chooseServerAlias(type: String?, issuers: Array<out Principal>?, socket: Socket?) =
            getServerAliases(type, issuers)?.firstOrNull()
        override fun chooseEngineServerAlias(type: String?, issuers: Array<out Principal>?, engine: javax.net.ssl.SSLEngine?) =
            chooseServerAlias(type, issuers, null)
        override fun getPrivateKey(alias: String?) = identity.key.takeIf { alias == "phone" }
        override fun getCertificateChain(alias: String?) = arrayOf(identity.certificate).takeIf { alias == "phone" }
    }

    fun context(identity: ServerIdentity, pc: String): SSLContext {
        require(normalize(pc) == pc && pc != identity.pin)
        verify(identity.certificate, identity.pin, SERVER_AUTH)
        return SSLContext.getInstance("TLS").apply {
            init(arrayOf(ServerKey(identity)), arrayOf(PcTrust(pc)), null)
            check(PROTOCOL in supportedSSLParameters.protocols)
        }
    }

    fun authenticate(raw: Socket, identity: ServerIdentity, pc: String): SSLSocket {
        // One context per connection prevents ticket/session resumption across approvals.
        val socket = context(identity, pc).socketFactory
            .createSocket(raw, raw.inetAddress.hostAddress, raw.port, true) as SSLSocket
        try {
            socket.useClientMode = false
            socket.enabledProtocols = arrayOf(PROTOCOL)
            socket.needClientAuth = true
            socket.soTimeout = 8000
            socket.startHandshake()
            val session = socket.session
            check(session.protocol == PROTOCOL && session.localCertificates.single() == identity.certificate)
            verify(session.peerCertificates.single() as X509Certificate, pc, CLIENT_AUTH)
            session.invalidate()
            return socket
        } catch (e: Exception) {
            raw.close()
            socket.close()
            throw e
        }
    }
}
