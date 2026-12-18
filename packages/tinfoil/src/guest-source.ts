import { createHash } from "node:crypto";

/**
 * Pure checks of GitHub's git metadata against content hashes. They run in a
 * worker (guest-source-worker.ts) so that parsing, sorting and hashing never
 * share the dispatch event loop, and their inputs are capped before any
 * sorting: genuine cvmimage trees have a few hundred entries in about 90 KB.
 */
export const MAX_COMMIT_BYTES = 256 * 1024;
export const MAX_TREE_BYTES = 1024 * 1024;
export const MAX_TREE_ENTRIES = 4096;
export const MAX_DIRECTORY_ENTRIES = 1024;

const sha1 = (type: string, body: Buffer) => createHash("sha1").update(Buffer.concat([Buffer.from(`${type} ${body.length}\0`), body])).digest("hex");
const HEX40 = /^[a-f0-9]{40}$/;
// No pi-tee-core import: this module also loads in the verification worker.
function reject(): never { throw Object.assign(new Error("TEE_GUEST_SOURCE_REJECTED"), { code: "TEE_GUEST_SOURCE_REJECTED" }); }
function parse(bytes: Buffer): any {
  try { return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); } catch { reject(); }
}

/**
 * Rebuilds a signed commit object from GitHub's verification payload, which is
 * the object without its signature header, and checks it against the commit
 * hash, so its tree is authenticated by that hash rather than by GitHub. An
 * unsigned commit's object cannot be rebuilt exactly from the API (it drops
 * time-zone offsets), so it is rejected and its criteria stay unknown.
 */
export function verifyCommitObject(commit: string, bytes: Buffer): string {
  if (bytes.length > MAX_COMMIT_BYTES) reject();
  const value = parse(bytes);
  if (!HEX40.test(commit) || value?.sha !== commit) reject();
  const payload = value.verification?.payload, signature = value.verification?.signature;
  if (typeof payload !== "string" || typeof signature !== "string" || payload.length > 65536 || signature.length > 16384) reject();
  const split = payload.indexOf("\n\n");
  if (split < 0 || !signature.endsWith("\n")) reject();
  // Git adds the signature as the last header, continuation lines indented by one space.
  const raw = `${payload.slice(0, split)}\ngpgsig ${signature.replaceAll("\n", "\n ")}\n${payload.slice(split + 1)}`;
  if (sha1("commit", Buffer.from(raw, "utf8")) !== commit) reject();
  const tree = /^tree ([a-f0-9]{40})\n/.exec(raw)?.[1];
  if (!tree) reject();
  return tree;
}

/** Object kind by authenticated tree-entry mode; the API's own `type` must agree. */
const KIND: Readonly<Record<string, string>> = { "100644": "blob", "100755": "blob", "120000": "blob", "040000": "tree", "160000": "commit" };

/**
 * Checks each directory on the way to `paths` against its tree hash. Returns
 * each path's blob id; null only where a verified directory lacks the name;
 * and `kind:<mode>` where the path, or a directory on the way, is some other
 * kind of entry (symlink, submodule, file instead of directory), which never
 * matches a reviewed blob.
 */
export function verifyTreeListing(tree: string, bytes: Buffer, paths: readonly string[]): Map<string, string | null> {
  if (bytes.length > MAX_TREE_BYTES) reject();
  const value = parse(bytes);
  if (value?.sha !== tree || value.truncated !== false || !Array.isArray(value.tree) || value.tree.length > MAX_TREE_ENTRIES) reject();
  const children = new Map<string, { name: string; mode: string; sha: string }[]>();
  const entries = new Map<string, { mode: string; sha: string }>();
  for (const entry of value.tree) {
    const { path, mode, type, sha } = entry ?? {};
    if (typeof path !== "string" || path.length > 4096 || typeof mode !== "string" || !Object.hasOwn(KIND, mode) || KIND[mode] !== type ||
        typeof sha !== "string" || !HEX40.test(sha) || entries.has(path) ||
        path.split("/").some(part => !part || part === "." || part === ".." || part.includes("\0"))) reject();
    entries.set(path, { mode, sha });
    const slash = path.lastIndexOf("/");
    const parent = slash < 0 ? "" : path.slice(0, slash);
    const list = children.get(parent) ?? [];
    if (list.length >= MAX_DIRECTORY_ENTRIES) reject();
    list.push({ name: path.slice(slash + 1), mode, sha });
    children.set(parent, list);
  }
  const verified = new Set<string>();
  const verifyDirectory = (dir: string, expected: string) => {
    if (verified.has(dir)) return;
    const list = [...(children.get(dir) ?? [])].sort((a, b) =>
      Buffer.compare(Buffer.from(a.name + (a.mode === "040000" ? "/" : "")), Buffer.from(b.name + (b.mode === "040000" ? "/" : ""))));
    const body = Buffer.concat(list.flatMap(e => [Buffer.from(`${e.mode === "040000" ? "40000" : e.mode} ${e.name}\0`), Buffer.from(e.sha, "hex")]));
    if (sha1("tree", body) !== expected) reject();
    verified.add(dir);
  };
  verifyDirectory("", tree);
  const result = new Map<string, string | null>();
  for (const path of paths) {
    const parts = path.split("/");
    let found: string | null | undefined;
    // Each directory is verified before its children are consulted, so every
    // entry used was hashed into a verified tree.
    for (let i = 1; i <= parts.length && found === undefined; i++) {
      const prefix = parts.slice(0, i).join("/");
      const entry = entries.get(prefix);
      if (!entry) found = null;
      else if (i === parts.length) found = entry.mode === "100644" || entry.mode === "100755" ? entry.sha : `kind:${entry.mode}`;
      else if (entry.mode !== "040000") found = `kind:${entry.mode}`;
      else verifyDirectory(prefix, entry.sha);
    }
    result.set(path, found ?? null);
  }
  return result;
}
