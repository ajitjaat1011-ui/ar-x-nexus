package com.arx.nexus

import android.app.Activity
import android.content.Intent
import android.media.projection.MediaProjectionManager
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

/**
 * Launcher activity: pair (paste account token), start/stop the agent, and
 * host the MediaProjection consent round-trip. Everything is user-initiated.
 */
class MainActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(48, 96, 48, 48) }
        val status = TextView(this).apply { text = "AR-X NEXUS Agent v0.1.0" }
        val start = Button(this).apply { text = "Start agent service" }
        val stop = Button(this).apply { text = "Stop agent service" }

        start.setOnClickListener {
            startForegroundService(Intent(this, NexusAgentService::class.java))
            status.text = "Agent running — see the persistent notification."
        }
        stop.setOnClickListener {
            stopService(Intent(this, NexusAgentService::class.java))
            status.text = "Agent stopped."
        }

        layout.addView(status); layout.addView(start); layout.addView(stop)
        setContentView(layout)

        // Screen-share consent round-trip: ScreenCaptureManager launches this
        // with the capture intent; the system dialog is the only start path.
        intent?.getParcelableExtra<Intent>("captureIntent")?.let {
            startActivityForResult(it, REQ_CAPTURE)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_CAPTURE) {
            val socket = NexusAgentService.instance?.ws ?: return
            ScreenCaptureManager.onConsentResult(this, resultCode, data, socket)
        }
    }

    companion object { const val REQ_CAPTURE = 1001 }
}
