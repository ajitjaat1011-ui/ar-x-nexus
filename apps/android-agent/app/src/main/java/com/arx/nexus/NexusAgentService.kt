package com.arx.nexus

import android.app.*
import android.content.Intent
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.arx.nexus.net.WsClient
import com.arx.nexus.device.Identity
import com.arx.nexus.files.FileBridge
import com.arx.nexus.hardware.HardwareBridge
import com.arx.nexus.ai.ToolExecutor
import kotlinx.coroutines.*

/**
 * Foreground agent service. Owns the WebSocket to the cloud backend and fans
 * control messages out to the feature bridges. The persistent notification is
 * REQUIRED and intentional: the user always knows the agent runs and can stop it.
 */
class NexusAgentService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    internal lateinit var ws: WsClient
    private lateinit var tools: ToolExecutor
    private val fileBridge by lazy { FileBridge(this) }
    private val hwBridge by lazy { HardwareBridge(this) }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        instance = this
        startForeground(NOTIF_ID, buildNotification("Connecting to NEXUS…"))
        val identity = Identity.load(this)
        tools = ToolExecutor(fileBridge, hwBridge) { requestId, ok, data, error ->
            ws.sendControl("tool.result", mapOf("requestId" to requestId, "ok" to ok, "data" to data, "error" to error))
        }
        ws = WsClient(
            serverUrl = Identity.serverUrl(this),
            deviceId = identity.deviceId,
            accountToken = Identity.accountToken(this),
            keyPem = identity.keyPem,
            onState = { msg -> scope.launch { updateNotification(msg) } },
            onControl = { type, payload -> scope.launch { handleControl(type, payload) } },
        )
        ws.connect()
    }

    private suspend fun handleControl(type: String, payload: Map<String, Any?>) {
        when (type) {
            "pair.claim", "auth.ok" -> updateNotification("Paired and online")
            "device.revoke", "device.revoked" -> {
                updateNotification("Access revoked — stopping")
                stopSelf() // revocation must always win, immediately
            }
            "stream.control" -> ScreenCaptureManager.onControl(this, ws, payload)
            "input.event" -> RemoteInputRelay.dispatch(payload) // forwarded to AccessibilityService
            "file.list" -> fileBridge.list(payload) { result -> ws.sendControl("file.list.result", result) }
            "file.get" -> fileBridge.send(payload, ws)
            "file.put" -> fileBridge.receive(payload, ws)
            "hw.request" -> hwBridge.request(payload) { state -> ws.sendControl("hw.state", state) }
            "notify.sync" -> NotificationListener.syncEnabled = payload["enabled"] == true
            "tool.invoke" -> tools.execute(
                requestId = payload["requestId"] as String,
                tool = payload["tool"] as String,
                args = @Suppress("UNCHECKED_CAST") (payload["args"] as? Map<String, Any?> ?: emptyMap()),
            )
        }
    }

    override fun onDestroy() {
        ws.close()
        ScreenCaptureManager.stop()
        instance = null
        scope.cancel()
        super.onDestroy()
    }

    private fun buildNotification(text: String): Notification =
        NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentTitle("AR-X NEXUS Agent")
            .setContentText(text) // always-visible active indicator — no stealth mode
            .setOngoing(true)
            .setContentIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
            .build()

    private fun updateNotification(text: String) {
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(text))
    }

    companion object {
        const val NOTIF_ID = 42
        const val CHANNEL_ID = "nexus-agent"
        @Volatile var instance: NexusAgentService? = null
    }
}
