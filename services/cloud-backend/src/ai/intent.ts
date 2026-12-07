/**
 * AR-X NEXUS AI operator — v0.1 intent layer.
 * RULE-BASED deterministic parser (documented honestly: not an LLM).
 * The LLM adapter slot: replace parseIntent() with any model that returns
 * { tool, args, explanation } validated against TOOL_POLICY. The permission
 * gate (confirm tokens) lives in the server and is independent of the parser,
 * so a model can never escalate its own privileges.
 */
export interface Intent { tool: string; args: Record<string, unknown>; explanation: string }

const day = 86400e3;

export function parseIntent(text: string): Intent {
  const t = text.toLowerCase().trim();

  // delete is destructive — check it first so it always wins when present
  if (/(delete|मिटाओ|हटाओ)/.test(t)) {
    return { tool: "delete_file", args: { query: t.replace(/delete|मिटाओ|हटाओ/g, "").trim() }, explanation: "Delete files matching the query. Destructive — requires explicit confirmation." };
  }

  if (/(battery|बैटरी)/.test(t)) {
    return { tool: "battery_status", args: {}, explanation: "Read phone battery and network status (read-only)." };
  }

  if (/(screen|स्क्रीन)/.test(t) && /(show|mirror|see|दिखाओ|view)/.test(t)) {
    return { tool: "show_screen", args: { quality: /low|कम/.test(t) ? "low" : "high" }, explanation: "Request screen streaming. The phone will still show a system MediaProjection consent dialog." };
  }

  if (/(screenshot|स्क्रीनशॉट)/.test(t)) {
    const dateFrom = /yesterday|कल/.test(t) ? new Date(Date.now() - day).toISOString().slice(0, 10) : undefined;
    return { tool: "find_files", args: { dir: "DCIM/Screenshots", ext: "png,jpg", dateFrom }, explanation: "Search screenshots folder" + (dateFrom ? ` for ${dateFrom}` : "") + "." };
  }

  if (/(video|वीडियो)/.test(t) && /(latest|newest|recent|transfer|send|भेजो|नया|ताज़ा)/.test(t)) {
    return { tool: "transfer_file", args: { dir: "DCIM/Camera", ext: "mp4", newest: true }, explanation: "Transfer the newest video to the laptop. This transmits file data and requires confirmation." };
  }

  if (/(file|फ़ाइल|folder|फ़ोल्डर)/.test(t) && /(list|show|find|दिखाओ|खोजो|ढूँढो)/.test(t)) {
    return { tool: "list_files", args: { dir: "/" }, explanation: "List files on the phone (read-only)." };
  }

  return { tool: "unknown", args: { text }, explanation: "No supported intent matched. v0.1 supports: battery, show screen, find screenshots, transfer latest video, list files, delete (with confirmation)." };
}
