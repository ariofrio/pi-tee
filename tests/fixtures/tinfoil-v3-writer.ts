import { writeFileSync } from "node:fs";
import fs from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { ProofStore, proofDirectory } from "../../packages/tinfoil/src/v3-cache.js";

const [dir, mode, clock] = process.argv.slice(2);
if (!dir) throw Error();
if (mode === "hold") {
  // Stop the real writer after staging but before rename, with the lock held.
  const write = fs.writeFile;
  fs.writeFile = async (...args) => {
    await write(...args);
    if (args[0] === join(dir, "pending.tmp")) {
      writeFileSync(join(dir, "ready"), "", { flag: "wx", mode: 0o600 });
      await new Promise(() => setInterval(() => {}, 1000));
    }
  };
  syncBuiltinESMExports();
}
const now = Number(clock);
Date.now = () => now;
const store = new ProofStore(await proofDirectory(true, dir), new Map(), new AbortController().signal);
await store.github(async () => new Response(null, { status: 403, headers: {
  "x-ratelimit-remaining": "0", "x-ratelimit-reset": String((now + 600000) / 1000),
} }), "https://api.github.com/");
