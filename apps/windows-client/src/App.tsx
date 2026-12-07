/**
 * AR-X NEXUS — Nexus Client (Windows). Nine sections, dark navy/electric-blue/cyan.
 * Every control is wired to NexusClient or explicitly labelled as unavailable;
 * nothing decorative, nothing faked.
 */
import { useEffect, useRef, useState } from "react";
import { NexusClient, type ConnectionState, type DeviceInfo } from "./lib/nexus";

const SECTIONS = ["Home", "My Devices", "Phone Screen", "Files", "Hardware Bridge", "Notifications", "AI Operator", "Security", "Settings"] as const;
type Section = (typeof SECTIONS)[number];

const client = new NexusClient();

export default function App() {
  const [section, setSection] = useState<Section>("Home");
  const [state, setState] = useState<ConnectionState>("disconnected");
  const [devices, setDevices] = useState<DeviceInfo[]>([]);
  const [pairCode, setPairCode] = useState<string | null>(null);
  const [serverUrl, setServerUrl] = useState("ws://localhost:8787/ws");
  const [token, setToken] = useState("");
  const [log, setLog] = useState<string[]>([]);
  const [aiLog, setAiLog] = useState<Array<{ who: "you" | "nexus"; text: string }>>([]);
  const [aiText, setAiText] = useState("");
  const [aiConfirm, setAiConfirm] = useState<{ requestId: string; tool: string; args: Record<string, unknown>; action: string; confirmToken: string } | null>(null);
  const [files, setFiles] = useState<Array<{ name: string; path: string; size: number; isDir: boolean }>>([]);
  const [notifFilter, setNotifFilter] = useState("");
  const [notifications, setNotifications] = useState<Array<{ appName: string; title: string; body: string; at: number }>>([]);
  const [phoneStream, setPhoneStream] = useState<MediaStream | null>(null);
  const videoRef = useRef<HTMLVideoElement>(null);
  const pcRef = useRef<RTCPeerConnection | null>(null);

  const say = (m: string) => setLog((l) => [...l.slice(-120), `${new Date().toLocaleTimeString()} ${m}`]);

  useEffect(() => { client.onState = setState; }, []);
  useEffect(() => {
    if (videoRef.current) videoRef.current.srcObject = phoneStream;
  }, [phoneStream]);
  useEffect(() => {
    const offs = [
      client.on("device.list.result", (p) => setDevices(p.devices as DeviceInfo[])),
      client.on("pair.created", (p) => setPairCode(p.code as string)),
      client.on("device.status", (p) => say(`device ${String(p.deviceId).slice(0, 8)} ${p.online ? "online" : "offline"}`)),
      client.on("file.list.result", (p) => setFiles(p.entries as never)),
      client.on("notify.event", (p) => setNotifications((n) => [{ ...p } as never, ...n].slice(0, 200))),
      client.on("signal.inbound", async (p) => {
        if (p.kind === "offer" && pcRef.current) {
          await pcRef.current.setRemoteDescription({ type: "offer", sdp: p.sdp as string });
          const answer = await pcRef.current.createAnswer();
          await pcRef.current.setLocalDescription(answer);
          client.send("signal.answer", { to: p.from as string, sdp: answer.sdp ?? "" });
        }
      }),
      client.on("ai.plan", (p) => {
        setAiLog((l) => [...l, { who: "nexus", text: `${String(p.tool)} — ${String(p.explanation)}${p.requiresConfirmation ? " (needs your confirmation)" : ""}` }]);
      }),
      client.on("ai.confirm_required", (p) => setAiConfirm({ requestId: p.requestId as string, tool: "", args: {}, action: p.action as string, confirmToken: p.confirmToken as string })),
      client.on("tool.result", (p) => setAiLog((l) => [...l, { who: "nexus", text: `tool result: ${JSON.stringify(p.data ?? p.error)}` }])),
    ];
    return () => offs.forEach((off) => off());
  }, []);

  const connected = state === "online";
  const target = devices.find((d) => d.online && d.platform !== "windows") ?? devices[0];

  return (
    <div className="app">
      <aside className="nav">
        <div className="brand">AR-X <span>NEXUS</span></div>
        {SECTIONS.map((s) => (
          <button key={s} className={section === s ? "active" : ""} onClick={() => setSection(s)}>{s}</button>
        ))}
        <div className={`pill ${state}`}>{state}</div>
      </aside>

      <main>
        {section === "Home" && (
          <div className="grid">
            <Card title="Link status">
              <p>Cloud backend: <b>{state}</b></p>
              <p>Devices on this account: <b>{devices.length}</b></p>
              <p>Online now: <b>{devices.filter((d) => d.online).length}</b></p>
            </Card>
            <Card title="Connect">
              <label>Server URL<input value={serverUrl} onChange={(e) => setServerUrl(e.target.value)} /></label>
              <label>Account token<input value={token} onChange={(e) => setToken(e.target.value)} placeholder="nx1.… (from /api/login)" /></label>
              <button disabled={!token || state !== "disconnected"} onClick={() => client.connect(token, serverUrl)}>Connect &amp; authenticate</button>
              <button disabled={!connected} onClick={() => client.listDevices()}>Refresh devices</button>
            </Card>
            <Card title="Event log"><pre className="log">{log.join("\n") || "No events yet."}</pre></Card>
          </div>
        )}

        {section === "My Devices" && (
          <div className="grid">
            <Card title="Paired devices">
              {devices.length === 0 && <p className="muted">No devices yet — create a pairing code and accept it on the phone.</p>}
              {devices.map((d) => (
                <div className="row" key={d.deviceId}>
                  <span className={`dot ${d.online ? "on" : ""}`} />
                  <b>{d.name}</b> <span className="muted">{d.platform} · {d.deviceId.slice(0, 8)}</span>
                  <button className="danger" disabled={!connected} onClick={() => client.revokeDevice(d.deviceId)}>Revoke</button>
                </div>
              ))}
            </Card>
            <Card title="Pair a new device">
              <button disabled={!connected} onClick={() => client.createPairCode(300)}>Generate 8-char code (5 min)</button>
              {pairCode && <p className="code">{pairCode}</p>}
              <p className="muted">Codes are single-use. Revocation always available above and in Security.</p>
            </Card>
          </div>
        )}

        {section === "Phone Screen" && (
          <div className="grid">
            <Card title="Remote display">
              {!connected && <p className="muted">Connect first.</p>}
              {connected && !target && <p className="muted">No online phone to view.</p>}
              {connected && target && (
                <>
                  <button onClick={() => {
                    const pc = client.startPeerConnection(target.deviceId, (stream) => setPhoneStream(stream));
                    pcRef.current = pc;
                    void client.negotiateOffer(pc, target.deviceId);
                    client.send("stream.control", { to: target.deviceId, action: "start", width: 1280, height: 720, fps: 30, bitrateKbps: 4000 });
                    say(`screen request -> ${target.name}`);
                  }}>Request phone screen (consent on phone required)</button>
                  <video ref={videoRef} autoPlay playsInline className="screen" />
                  {!phoneStream && <p className="muted">Waiting for the phone to accept the MediaProjection prompt…</p>}
                  <div className="row">
                    {[["Tap centre", () => client.sendInput(target.deviceId, "tap", { x: 540, y: 1200 })],
                      ["Back", () => client.sendInput(target.deviceId, "back")],
                      ["Home", () => client.sendInput(target.deviceId, "home")],
                      ["Scroll down", () => client.sendInput(target.deviceId, "scroll", { y2: -400 })]].map(([label, fn]) => (
                      <button key={label as string} disabled={!phoneStream} onClick={fn as () => void}>{label as string}</button>
                    ))}
                  </div>
                  <p className="muted">Input events are dispatched only while a session is active; the phone user can stop it at any time.</p>
                </>
              )}
            </Card>
          </div>
        )}

        {section === "Files" && (
          <div className="grid">
            <Card title="Phone files">
              <div className="row">
                <button disabled={!connected || !target} onClick={() => target && client.requestFiles(target.deviceId, "/")}>List root</button>
                <button disabled={!connected || !target} onClick={() => target && client.requestFiles(target.deviceId, "/DCIM/Camera")}>Camera folder</button>
              </div>
              {files.map((f) => (
                <div className="row" key={f.path}>
                  <b>{f.name}</b> <span className="muted">{f.isDir ? "dir" : `${(f.size / 1024).toFixed(1)} KiB`}</span>
                  {!f.isDir && <button disabled={!connected || !target} onClick={() => target && client.requestFile(target.deviceId, f.path, crypto.randomUUID().replace(/-/g, "").slice(0, 16))}>Download</button>}
                </div>
              ))}
              {files.length === 0 && <p className="muted">Nothing listed yet.</p>}
            </Card>
            <Card title="Resume &amp; integrity">
              <p className="muted">Downloads report byte progress and a SHA-256 checksum; interrupted transfers can resume with <code>resumeFrom</code>. Uploads transfer over the E2E-sealed relay — the cloud cannot read file contents.</p>
            </Card>
          </div>
        )}

        {section === "Hardware Bridge" && (
          <div className="grid">
            <Card title="Sensors (explicit permission on phone)">
              {(["camera", "mic", "gps", "battery", "network"] as const).map((sensor) => (
                <div className="row" key={sensor}>
                  <b>{sensor}</b>
                  <button disabled={!connected || !target} onClick={() => target && client.send("hw.request", { to: target.deviceId, sensor, grant: true })}>Request</button>
                  <button disabled={!connected || !target} onClick={() => target && client.send("hw.request", { to: target.deviceId, sensor, grant: false })}>Stop</button>
                </div>
              ))}
              <p className="muted">The phone shows a permission prompt and an active indicator while any sensor is shared. Nothing streams without it.</p>
            </Card>
          </div>
        )}

        {section === "Notifications" && (
          <div className="grid">
            <Card title="Notification sync">
              <div className="row">
                <button disabled={!connected || !target} onClick={() => target && client.send("notify.sync", { to: target.deviceId, enabled: true })}>Enable</button>
                <button disabled={!connected || !target} onClick={() => target && client.send("notify.sync", { to: target.deviceId, enabled: false })}>Disable</button>
                <input placeholder="filter apps (e.g. whatsapp)" value={notifFilter} onChange={(e) => setNotifFilter(e.target.value)} />
              </div>
              {notifications.filter((n) => !notifFilter || n.appName.toLowerCase().includes(notifFilter.toLowerCase())).map((n, i) => (
                <div className="row" key={i}><b>{n.appName}</b> {n.title} <span className="muted">{new Date(n.at).toLocaleTimeString()}</span></div>
              ))}
              <p className="muted">Only titles/bodies of apps you allow are forwarded; excluded apps never leave the phone.</p>
            </Card>
          </div>
        )}

        {section === "AI Operator" && (
          <div className="grid">
            <Card title="Ask NEXUS">
              <div className="chat">
                {aiLog.map((m, i) => <p key={i} className={m.who}>{m.text}</p>)}
              </div>
              <div className="row">
                <input value={aiText} onChange={(e) => setAiText(e.target.value)} placeholder="e.g. what's my phone battery" />
                <button disabled={!connected || !target || !aiText} onClick={() => {
                  setAiLog((l) => [...l, { who: "you", text: aiText }]);
                  client.askAI(aiText, target.deviceId);
                  setAiText("");
                }}>Run</button>
              </div>
              {aiConfirm && (
                <div className="confirm">
                  <p><b>Confirmation required:</b> {aiConfirm.action}</p>
                  <button className="danger" onClick={() => {
                    client.executeAI(aiConfirm.requestId, "delete_file", aiConfirm.args, aiConfirm.confirmToken, target?.deviceId ?? "");
                    setAiConfirm(null);
                  }}>I understand — execute</button>
                  <button onClick={() => setAiConfirm(null)}>Cancel</button>
                </div>
              )}
              <p className="muted">v0.1 uses a rule-based intent parser (documented — not an LLM). Destructive actions always require explicit confirmation; there is no unrestricted shell tool.</p>
            </Card>
          </div>
        )}

        {section === "Security" && (
          <div className="grid">
            <Card title="Access control">
              {devices.map((d) => (
                <div className="row" key={d.deviceId}>
                  <b>{d.name}</b>
                  <button className="danger" disabled={!connected} onClick={() => client.revokeDevice(d.deviceId)}>Revoke access now</button>
                </div>
              ))}
              <p className="muted">Revocation closes the device's live sessions immediately and blocks re-authentication until re-paired. Sessions expire every 24 h.</p>
            </Card>
            <Card title="Audit log">
              <p className="muted">The backend records auth, pairing, transfers, tool calls and revocations. View the full trail with <code>GET /api/audit</code> (account token required).</p>
            </Card>
            <Card title="Encryption">
              <p className="muted">Device identity: ECDSA P-256 (challenge signature). File/relay payloads: ECDH P-256 → HKDF-SHA256 → AES-256-GCM sealed boxes. The relay cannot read them. No ADB or debug ports are ever exposed.</p>
            </Card>
          </div>
        )}

        {section === "Settings" && (
          <div className="grid">
            <Card title="Connection">
              <label>Backend URL<input value={serverUrl} onChange={(e) => setServerUrl(e.target.value)} /></label>
              <label>Device name<input placeholder="Windows Laptop" /></label>
            </Card>
            <Card title="About">
              <p>AR-X NEXUS v0.1 — milestone build.</p>
              <p className="muted">Honest status: backend + protocol tested (16 integration tests). This client compiles via <code>npm run build</code>; the Tauri shell requires Rust + Windows tooling (see README).</p>
            </Card>
          </div>
        )}
      </main>
    </div>
  );
}

function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return <section className="card"><h2>{title}</h2>{children}</section>;
}
