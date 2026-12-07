package com.arx.nexus.device

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import java.security.*
import java.util.Base64

/**
 * Device identity: ECDSA P-256 generated inside Android Keystore.
 * The private key never leaves the StrongBox/TEE; only the public PEM is sent
 * to the server. Auth = signature over the server's one-time nonce.
 */
object Identity {
    private const val ALIAS = "arx-nexus-device"

    data class Id(val deviceId: String, val keyPem: String, val accountToken: String)

    fun ensureKeyPair(): PublicKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getEntry(ALIAS, null) as? KeyStore.PrivateKeyEntry)?.let { return it.certificate.publicKey }
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.KEY_ALGORITHM_EC)
            .setAlgorithmParameterSpec(java.security.spec.ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(false) // auth is per-session at the app layer
            .build()
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        kpg.initialize(spec)
        return kpg.generateKeyPair().public
    }

    fun signNonce(nonceB64: String): String {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val entry = ks.getEntry(ALIAS, null) as KeyStore.PrivateKeyEntry
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(entry.privateKey)
        sig.update(Base64.getDecoder().decode(nonceB64))
        return Base64.getEncoder().encodeToString(sig.sign())
    }

    fun publicKeyPem(pub: PublicKey): String =
        "-----BEGIN PUBLIC KEY-----\n" +
            Base64.getEncoder().encodeToString(pub.encoded).chunked(64).joinToString("\n") +
            "\n-----END PUBLIC KEY-----"

    fun deviceId(pub: PublicKey): String {
        val md = MessageDigest.getInstance("SHA-256")
        return md.digest(publicKeyPem(pub).toByteArray()).take(16).joinToString("") { "%02x".format(it) }
    }

    fun load(ctx: Context): Id {
        val pub = ensureKeyPair()
        val prefs = prefs(ctx)
        return Id(deviceId(pub), publicKeyPem(pub), prefs.getString("accountToken", "") ?: "")
    }

    fun saveToken(ctx: Context, token: String) { prefs(ctx).edit().putString("accountToken", token).apply() }
    fun accountToken(ctx: Context): String = prefs(ctx).getString("accountToken", "") ?: ""
    fun serverUrl(ctx: Context): String = prefs(ctx).getString("serverUrl", "wss://nexus.example.com/ws") ?: ""

    private fun prefs(ctx: Context) =
        EncryptedSharedPreferences.create(
            ctx, "nexus-identity",
            MasterKey.Builder(ctx).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
}
