package com.arx.nexus.input

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Path
import android.view.accessibility.AccessibilityEvent

/**
 * Remote input (feature C). Dispatches tap/swipe/scroll/type ONLY while a
 * screen-share session the user approved is active. The service is declared
 * openly in system settings; disabling it (or revoking device access) stops
 * all remote input immediately. It never observes UI content — events are
 * ignored; it only produces gestures the user is watching live.
 */
class RemoteInputService : AccessibilityService() {

    override fun onServiceConnected() {
        instance = this
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) { /* intentionally unused */ }
    override fun onInterrupt() { /* user or system can interrupt at any time */ }

    private fun tap(x: Float, y: Float) {
        val path = Path().apply { moveTo(x, y) }
        dispatchGesture(GestureDescription.Builder().addStroke(GestureDescription.StrokeDescription(path, 0, 80)).build(), null, null)
    }

    private fun swipe(x1: Float, y1: Float, x2: Float, y2: Float) {
        val path = Path().apply { moveTo(x1, y1); lineTo(x2, y2) }
        dispatchGesture(GestureDescription.Builder().addStroke(GestureDescription.StrokeDescription(path, 0, 300)).build(), null, null)
    }

    companion object {
        @Volatile var instance: RemoteInputService? = null
        @Volatile var sessionActive = false // set true only while MediaProjection consent is live

        fun dispatch(payload: Map<String, Any?>) {
            val svc = instance ?: return
            if (!sessionActive) return // hard gate: no approved screen session, no input
            when (payload["action"] as? String) {
                "tap" -> svc.tap((payload["x"] as Number).toFloat(), (payload["y"] as Number).toFloat())
                "swipe", "scroll" -> svc.swipe(
                    (payload["x"] as? Number ?: 0).toFloat(), (payload["y"] as? Number ?: 0).toFloat(),
                    (payload["x2"] as? Number ?: 0).toFloat(), (payload["y2"] as? Number ?: 0).toFloat(),
                )
                "back" -> svc.performGlobalAction(GLOBAL_ACTION_BACK)
                "home" -> svc.performGlobalAction(GLOBAL_ACTION_HOME)
                // "text"/"key": dispatched via clipboard + IME in v0.2; not silently enabled in v0.1
            }
        }
    }
}

/** Thin alias so the service class name reads clearly at call sites. */
typealias RemoteInputRelay = RemoteInputService.Companion
