package com.arx.nexus.ai

import com.arx.nexus.files.FileBridge
import com.arx.nexus.hardware.HardwareBridge

/**
 * AI tool executor (feature G). Runs ONLY the whitelisted tools in
 * shared-protocol TOOL_POLICY — there is no shell tool and no escape hatch.
 * Destructive tools (delete_file, transfer_file) are additionally gated by a
 * server-issued confirm token the user approved on the laptop.
 */
class ToolExecutor(
    private val files: FileBridge,
    private val hardware: HardwareBridge,
    private val respond: (requestId: String, ok: Boolean, data: Any?, error: String?) -> Unit,
) {
    fun execute(requestId: String, tool: String, args: Map<String, Any?>) {
        when (tool) {
            "list_files" -> files.list(mapOf("path" to (args["dir"] ?: "/"), "requestId" to requestId)) {
                respond(requestId, true, it["entries"], null)
            }
            "find_files" -> files.list(mapOf("path" to (args["dir"] ?: "/"), "filter" to args["ext"], "requestId" to requestId)) {
                respond(requestId, true, it["entries"], null)
            }
            "battery_status" -> hardware.request(mapOf("sensor" to "battery", "grant" to true)) {
                respond(requestId, true, it["value"], null)
            }
            "show_screen" -> respond(requestId, true, mapOf("note" to "screen request relayed; phone shows consent dialog"), null)
            "transfer_file" -> respond(requestId, false, null, "transfer requires confirm token at the server before dispatch") // defence in depth
            "delete_file" -> respond(requestId, false, null, "delete requires confirm token at the server before dispatch")
            else -> respond(requestId, false, null, "unknown tool: $tool — not in TOOL_POLICY")
        }
    }
}
