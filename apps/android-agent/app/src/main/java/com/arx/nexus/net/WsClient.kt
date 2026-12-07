package com.arx.nexus.net

import android.util.Log
import okhttp3.*
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * WebSocket control channel. Signs the server challenge with the device's
 * ECDSA P-256 key (KeyStore-backed — see device/Identity.kt) and relays JSON
 * envelopes per packages/shared-protocol.
 */
class WsClient(
    private val serverUrl: String,
    private val deviceId: String,
    private val accountToken: String,
    private val keyPem: String,
    private val onState: (String) -> Unit,
    private val onControl: (String, Map<String, Any?>) -> Unit,
) {
    private var ws: WebSocket? = null
    private var challenge: String = ""
    private val client = OkHttpClient.Builder()
        .pingInterval(20, TimeUnit.SECONDS)
        .retryOnConnectionFailure(true)
        .build()

    fun connect() {
        onState("Connecting…")
        val request = Request.Builder().url(serverUrl).build()
        ws = client.newWebSocket(request, object : WebSocketListener() {
            override fun onMessage(webSocket: WebSocket, text: String) {
                val env = JSONObject(text)
                val type = env.getString("type")
                val payload = env.optJSONObject("payload") ?: JSONObject()
                if (type == "challenge") {
                    challenge = payload.getString("nonce")
                    authenticate()
                    return
                }
                val map = mutableMapOf<String, Any?>()
                payload.keys().forEach { k -> map[k] = payload.get(k) }
                onControl(type, map)
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                Log.w("NexusWs", "connection failed: ${t.message}")
                onState("Disconnected — retrying in 5 s")
                android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({ connect() }, 5000)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                onState("Closed")
            }
        })
    }

    private fun authenticate() {
        // ECDSA P-256 over the server nonce using the KeyStore private key.
        val signature = device.Identity.signNonce(challenge)
        sendControl(
            "auth.device",
            mapOf(
                "accountToken" to accountToken,
                "deviceId" to deviceId,
                "publicKeyPem" to keyPem,
                "signatureB64" to signature,
                "name" to android.os.Build.MODEL,
            ),
        )
        onState("Authenticating…")
    }

    fun sendControl(type: String, payload: Map<String, Any?>) {
        val env = JSONObject()
            .put("v", 1)
            .put("id", java.util.UUID.randomUUID().toString())
            .put("type", type)
            .put("ts", System.currentTimeMillis())
            .put("payload", JSONObject(payload))
        ws?.send(env.toString())
    }

    fun sendBinary(bytes: ByteArray) { ws?.send(bytes.toByteString()) }

    fun close() { ws?.close(1000, "agent stopping") }
}

private fun ByteArray.toByteString(): okio.ByteString = okio.ByteString.of(*this)
