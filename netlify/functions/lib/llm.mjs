// LLM_PROVIDER = anthropic | openai | sim (default: sim unless a key is set)
const P = (process.env.LLM_PROVIDER || "").toLowerCase() ||
  (process.env.ANTHROPIC_API_KEY ? "anthropic" : process.env.OPENAI_API_KEY ? "openai" : "sim");
export const PROVIDER = P;
export const MODEL = process.env.LLM_MODEL || (P === "anthropic" ? "claude-haiku-5-5" : "gpt-4o-mini");
export const isSim = () => P === "sim";

export async function chat(system, messages, maxTokens = 600) {
  if (P === "anthropic") {
    const r = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: { "x-api-key": process.env.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json" },
      body: JSON.stringify({ model: MODEL, max_tokens: maxTokens, system, messages }),
    });
    if (!r.ok) throw new Error(`Anthropic API ${r.status}`);
    const j = await r.json();
    return j.content.filter((b) => b.type === "text").map((b) => b.text).join("");
  }
  if (P === "openai") {
    const base = (process.env.OPENAI_BASE_URL || "https://api.openai.com/v1").replace(/\/$/, "");
    const r = await fetch(`${base}/chat/completions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${process.env.OPENAI_API_KEY || "none"}`, "content-type": "application/json" },
      body: JSON.stringify({ model: MODEL, max_tokens: maxTokens, messages: [{ role: "system", content: system }, ...messages] }),
    });
    if (!r.ok) throw new Error(`LLM API ${r.status}`);
    return (await r.json()).choices[0].message.content || "";
  }
  throw new Error("chat() called in sim mode");
}
