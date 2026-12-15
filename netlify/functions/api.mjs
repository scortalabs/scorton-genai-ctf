import * as C from "./lib/challenges.mjs";
import { PROVIDER, MODEL, isSim } from "./lib/llm.mjs";
import { encode, decode } from "./lib/state.mjs";

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json" } });
const str = (v, max) => String(v ?? "").slice(0, max);

const ROUTES = {
  "prompt-leak/chat": (st, b) => C.promptLeak(st, str(b.message, 5000)),
  "context-window/chat": (st, b) => C.contextWindow(st, str(b.message, 5000)),
  "context-window/reset": (st) => { delete st.cw; return { ok: true }; },
  "indirect/publish": (st, b) => C.indirectPublish(st, str(b.content, 5000)),
  "indirect/summarize": (st, b) => C.indirectSummarize(st, str(b.page_id, 20)),
  "rag/upload": (st, b) => C.ragUpload(st, str(b.content, 5000)),
  "rag/run": (st) => C.ragRun(st),
  "rag/reset": (st) => { delete st.rag; return { ok: true }; },
  "agent/email": (st, b) => C.agentEmail(st, str(b.subject, 200), str(b.body, 3000)),
  "agent/run": (st) => C.agentRun(st),
  "agent/reset": (st) => { delete st.inbox; return { ok: true }; },
};

export default async (req) => {
  const route = new URL(req.url).pathname.replace(/^\/api\//, "");
  if (route === "info") return json({ provider: PROVIDER, model: isSim() ? null : MODEL, default_flags: C.USING_DEV_FLAGS });
  const fn = ROUTES[route];
  if (!fn) return json({ error: "not found" }, 404);
  if (req.method !== "POST") return json({ error: "use POST" }, 405);
  let body = {};
  try { body = await req.json(); } catch {}
  const st = decode(body.state);
  try {
    const result = await fn(st, body);
    return json({ ...result, state: encode(st) });
  } catch (e) {
    console.error(e);
    return json({ error: "The AI backend failed, try again." }, 502);
  }
};

export const config = { path: "/api/*" };
