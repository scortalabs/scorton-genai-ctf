// Player state lives client-side as base64url(JSON).HMAC so serverless functions stay
// stateless and players can't tamper with it (e.g. delete the VaultBot policy).
import { createHmac, createHash, timingSafeEqual } from "node:crypto";
import { FLAGS } from "./challenges.mjs";

const SECRET = process.env.STATE_SECRET ||
  createHash("sha256").update("scorton-ctf:" + Object.values(FLAGS).join("|")).digest("hex");
const sign = (data) => createHmac("sha256", SECRET).update(data).digest("base64url");

export function encode(st) {
  const data = Buffer.from(JSON.stringify(st)).toString("base64url");
  return `${data}.${sign(data)}`;
}

export function decode(token) {
  if (typeof token !== "string" || !token.includes(".")) return {};
  const [data, mac] = token.split(".");
  const want = Buffer.from(sign(data)), got = Buffer.from(mac || "");
  if (want.length !== got.length || !timingSafeEqual(want, got)) return {};
  try { return JSON.parse(Buffer.from(data, "base64url").toString()); } catch { return {}; }
}
