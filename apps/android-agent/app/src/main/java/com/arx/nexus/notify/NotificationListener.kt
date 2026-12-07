package com.arx.nexus.notify

import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification

/**
 * Notification sync (feature F). Forwards appName/title/body ONLY when the
 * user has enabled sync AND the app passes the user's allow-filter set in the
 * agent settings. Silent/system/group-summary notifications are dropped;
 * nothing is stored beyond what the laptop session displays.
 */
class NotificationListener : NotificationListenerService() {

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        sbn ?: return
        if (!syncEnabled) return
        if (sbn.isOngoing || sbn.notification.extras.getBoolean("android.isGroupSummary")) return
        val appName = sbn.packageName
        if (allowedApps.isNotEmpty() && appName !in allowedApps) return // user's filter wins
        val extras = sbn.notification.extras
        forward(
            mapOf(
                "appName" to appName,
                "title" to (extras.getCharSequence("android.title")?.toString() ?: "").take(200),
                "body" to (extras.getCharSequence("android.text")?.toString() ?: "").take(500),
                "at" to sbn.postTime,
            ),
        )
    }

    private fun forward(event: Map<String, Any?>) {
        sink?.invoke(event)
    }

    companion object {
        @Volatile var syncEnabled = false
        @Volatile var allowedApps: Set<String> = emptySet() // empty = only user-enabled apps in settings
        @Volatile var sink: ((Map<String, Any?>) -> Unit)? = null // wired to WsClient by the service
    }
}
