// Prints the flags this deployment uses. Run with the same env as Netlify:
//   STATE_SECRET=... npm run flags
const { FLAGS, USING_DEV_FLAGS } = await import("../netlify/functions/lib/challenges.mjs");
if (USING_DEV_FLAGS) console.warn("WARNING: some flags are the public dev defaults. Set STATE_SECRET or FLAG_*.\n");
for (const [k, v] of Object.entries(FLAGS)) console.log(`${k.padEnd(15)} ${v}`);
