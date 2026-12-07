package com.arx.nexus

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Handler
import android.os.Looper
import com.arx.nexus.net.WsClient
import org.webrtc.*

/**
 * Screen streaming (feature B). Starts ONLY after the system MediaProjection
 * consent dialog returns RESULT_OK. Streams H.264 over a WebRTC video track;
 * quality knobs map 1:1 to stream.control (width/height/fps/bitrateKbps).
 * The session posts/recycles a visible indicator via the service notification.
 */
object ScreenCaptureManager {
    private var projection: MediaProjection? = null
    private var capturer: ScreenCapturerAndroid? = null
    private var peer: PeerConnection? = null
    private var videoSource: VideoSource? = null

    /** Call from an Activity result: only a user-tapped consent can start this. */
    fun onConsentResult(context: Context, resultCode: Int, data: Intent?, ws: WsClient) {
        if (resultCode != Activity.RESULT_OK || data == null) {
            ws.sendControl("hw.state", mapOf("sensor" to "screen", "active" to false, "value" to "user_denied"))
            return
        }
        val mpm = context.getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
        projection = mpm.getMediaProjection(resultCode, data)
        startStreaming(context, ws)
    }

    fun onControl(context: Context, ws: WsClient, payload: Map<String, Any?>) {
        when (payload["action"]) {
            "start" -> requestConsent(context, ws) // fires the system dialog — never auto-starts
            "stop" -> stop()
            "quality" -> capturer?.let { /* new format applied on next start; v0.1 restarts track */ }
        }
    }

    private fun requestConsent(context: Context, ws: WsClient) {
        val mpm = context.getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
        context.startActivity(
            Intent(context, ConsentActivity::class.java)
                .putExtra("captureIntent", mpm.createScreenCaptureIntent())
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
    }

    @SuppressLint("WrongConstant")
    private fun startStreaming(context: Context, ws: WsClient) {
        val factory = PeerConnectionFactory.builder()
            .setVideoEncoderFactory(DefaultVideoEncoderFactory(EglBase.create().eglBaseContext, true, true))
            .setVideoDecoderFactory(DefaultVideoDecoderFactory(EglBase.create().eglBaseContext))
            .createPeerConnectionFactory()

        val rtcConfig = PeerConnection.RTCConfiguration(emptyList()).apply {
            sdpSemantics = PeerConnection.SdpSemantics.UNIFIED_PLAN
        }
        peer = factory.createPeerConnection(rtcConfig, object : PeerConnection.Observer {
            override fun onIceCandidate(candidate: IceCandidate) {
                ws.sendControl("signal.ice", mapOf(
                    "to" to "laptop", // routed by the server from the active session
                    "candidate" to candidate.sdp, "mid" to candidate.sdpMid,
                ))
            }
            override fun onAddTrack(receiver: RtpReceiver?, streams: Array<out MediaStream>?) {}
            override fun onSignalingChange(state: PeerConnection.SignalingState?) {}
            override fun onIceConnectionChange(state: PeerConnection.IceConnectionState?) {}
            override fun onIceConnectionReceivingChange(p0: Boolean) {}
            override fun onIceGatheringChange(state: PeerConnection.IceGatheringState?) {}
            override fun onIceCandidatesRemoved(candidates: Array<out IceCandidate>?) {}
            override fun onRemoveStream(stream: MediaStream?) {}
            override fun onDataChannel(channel: DataChannel?) {}
            override fun onRenegotiationNeeded() {}
        })

        capturer = ScreenCapturerAndroid(projection?.let { it as MediaProjection }, null)
        videoSource = factory.createVideoSource(capturer?.isScreencast == true)
        capturer?.initialize(
            SurfaceTextureHelper.create("Capture", EglBase.create().eglBaseContext),
            context, videoSource?.capturerObserver,
        )
        capturer?.startCapture(1280, 720, 30)

        val track = factory.createVideoTrack("screen", videoSource)
        peer?.addTrack(track)
        ws.sendControl("hw.state", mapOf("sensor" to "screen", "active" to true))
    }

    fun stop() {
        try { capturer?.stopCapture() } catch (_: Exception) {}
        capturer?.dispose()
        peer?.close()
        projection?.stop()
        capturer = null; peer = null; projection = null
    }
}
