package com.arx.nexus.hardware

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build

/**
 * Hardware bridge (feature E). Every sensor requires a runtime permission the
 * user grants in-app; while active, the service notification shows an
 * indicator. v0.1 exposes battery + network (no permission needed) and the
 * permission-gated camera/gps/mic entry points that the Activities drive.
 */
class HardwareBridge(private val context: Context) {

    fun request(payload: Map<String, Any?>, respond: (Map<String, Any?>) -> Unit) {
        val sensor = payload["sensor"] as? String ?: return
        val grant = payload["grant"] == true
        when (sensor) {
            "battery" -> respond(mapOf("sensor" to "battery", "active" to grant, "value" to batteryPct()))
            "network" -> respond(mapOf("sensor" to "network", "active" to grant, "value" to networkType()))
            "gps", "camera", "mic" -> {
                // Permission prompts fire from the Activity layer; we only report state.
                respond(mapOf("sensor" to sensor, "active" to grant && hasPermission(sensor)))
            }
        }
    }

    private fun batteryPct(): Int {
        val filter = IntentFilter(Intent.ACTION_BATTERY_CHANGED)
        val status: Intent? = context.registerReceiver(null, filter)
        val level = status?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = status?.getIntExtra(BatteryManager.EXTRA_SCALE, -1) ?: -1
        return if (level >= 0 && scale > 0) (level * 100 / scale) else -1
    }

    private fun networkType(): String =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as android.net.ConnectivityManager
            cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }?.let { caps ->
                when {
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                    else -> "other"
                }
            } ?: "none"
        } else "unknown"

    private fun hasPermission(sensor: String): Boolean = when (sensor) {
        "gps" -> context.checkSelfPermission(android.Manifest.permission.ACCESS_FINE_LOCATION) == 0
        "camera" -> context.checkSelfPermission(android.Manifest.permission.CAMERA) == 0
        "mic" -> context.checkSelfPermission(android.Manifest.permission.RECORD_AUDIO) == 0
        else -> true
    }
}
