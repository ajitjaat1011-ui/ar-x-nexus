/** AR-X NEXUS — entry point. `npm run dev` starts the cloud backend on :8787 (or PORT). */
import { NexusServer, MemoryStorage } from "./server.js";

const port = Number(process.env.PORT ?? 8787);
const server = new NexusServer(new MemoryStorage(), undefined, (m) => console.log(`[nexus] ${m}`));
server.start(port).then((p) => {
  console.log(`[nexus] cloud backend listening on :${p}`);
  console.log(`[nexus] endpoints: POST /api/register /api/login, GET /api/devices, WS /ws`);
});
