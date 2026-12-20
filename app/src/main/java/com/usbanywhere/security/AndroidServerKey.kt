package com.usbanywhere.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec

internal object AndroidServerKey {
    private const val ALIAS = "usbanywhere.secure.server.v1"
    private const val STORE = "AndroidKeyStore"
    private fun store() = KeyStore.getInstance(STORE).apply { load(null) }

    fun remove() = store().deleteEntry(ALIAS)

    fun create(): ServerIdentity {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            // Conscrypt also signs pre-hashed TLS transcripts through NONEwithECDSA.
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_NONE)
            .build()
        val pair = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE)
            .apply { initialize(spec) }.generateKeyPair()
        store().setKeyEntry(ALIAS, pair.private, null, arrayOf(serverCertificate(pair)))
        return load()
    }

    fun load(): ServerIdentity {
        val store = store()
        val key = store.getKey(ALIAS, null) as PrivateKey
        check(key.encoded == null)
        val identity = ServerIdentity(key, store.getCertificate(ALIAS) as X509Certificate)
        TlsSocketFactoryHelper.verify(identity.certificate, identity.pin, TlsSocketFactoryHelper.SERVER_AUTH)
        return identity
    }
}
