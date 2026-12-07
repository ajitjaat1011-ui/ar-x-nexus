/**
 * AR-X NEXUS — edge router. All traffic (REST + WebSocket upgrades) is forwarded
 * to the NexusHub Durable Object, which owns protocol state and sockets.
 */
import { NexusHub } from "./hub.js";

export { NexusHub };

export default {
  async fetch(request: Request, env: { HUB: DurableObjectNamespace }): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-headers": "authorization, content-type",
          "access-control-allow-methods": "GET, POST, OPTIONS",
        },
      });
    }
    const stub = env.HUB.get(env.HUB.idFromName("nexus-hub"));
    return stub.fetch(request);
  },
} satisfies ExportedHandler<{ HUB: DurableObjectNamespace }>;
