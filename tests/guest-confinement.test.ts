import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { parsePolicy, isolationLevel, ISOLATION_CRITERIA, type IsolationCriterionId } from "pi-tee-core";
import {
  assessGuestConfinement, CONFINEMENT_PROFILE, CONFINEMENT_REVIEW, guestSourceNow, loadGuestSource, verifyCommitObject, verifyTreeListing, type ConfinementReview,
} from "../packages/tinfoil/src/guest-confinement.js";
import { appraiseWorker } from "../packages/tinfoil/src/worker-appraisal.js";
import { MAX_DIRECTORY_ENTRIES, MAX_TREE_BYTES, MAX_TREE_ENTRIES } from "../packages/tinfoil/src/guest-source.js";
import { claim, report, verdict } from "./gpu-fixture.js";

// A synthetic repository. Its hashes were checked against `git write-tree`
// and `git hash-object -t commit`; names exercise git's tree ordering
// ("a-b" < "a/" < "a0") and an executable mode.
const files: Record<string, { content: string; mode?: string }> = {
  "a/b/c.txt": { content: "one\n" }, "a/d.txt": { content: "two\n" }, "a-b": { content: "three\n" }, a0: { content: "four\n" },
  "bin/run": { content: "#!/bin/sh\n", mode: "100755" },
};
const TREE = "2d7b5a04bdf45b68fb013ad293472e39ee8d4f5e";
const COMMIT = "c36677f9cd5ac30a37c9b7b6f554c63fcd08c4e5";
const gitHash = (type: string, body: Buffer) => createHash("sha1").update(Buffer.concat([Buffer.from(`${type} ${body.length}\0`), body])).digest("hex");
const blob = (content: string) => gitHash("blob", Buffer.from(content));

type Entry = { path: string; mode: string; type: string; sha: string };
/** API-shaped recursive listing and root tree hash for a set of files. */
function repository(set: Record<string, { content: string; mode?: string }>): { root: string; entries: Entry[] } {
  const trees = new Map<string, { name: string; mode: string; sha: string }[]>();
  const add = (dir: string, entry: { name: string; mode: string; sha: string }) => trees.set(dir, [...(trees.get(dir) ?? []), entry]);
  for (const [path, { content, mode }] of Object.entries(set)) {
    const i = path.lastIndexOf("/");
    add(i < 0 ? "" : path.slice(0, i), { name: path.slice(i + 1), mode: mode ?? "100644", sha: blob(content) });
  }
  const out: Entry[] = [];
  const hashDir = (dir: string): string => {
    for (const sub of new Set([...trees.keys()].filter(d => d !== dir && d.startsWith(dir ? `${dir}/` : "") && !d.slice(dir ? dir.length + 1 : 0).includes("/")))) {
      const sha = hashDir(sub);
      add(dir, { name: sub.slice(sub.lastIndexOf("/") + 1), mode: "040000", sha });
      out.push({ path: sub, mode: "040000", type: "tree", sha });
    }
    const list = [...trees.get(dir)!].sort((a, b) => Buffer.compare(Buffer.from(a.name + (a.mode === "040000" ? "/" : "")), Buffer.from(b.name + (b.mode === "040000" ? "/" : ""))));
    return gitHash("tree", Buffer.concat(list.flatMap(e => [Buffer.from(`${e.mode === "040000" ? "40000" : e.mode} ${e.name}\0`), Buffer.from(e.sha, "hex")])));
  };
  const root = hashDir("");
  for (const [path, { content, mode }] of Object.entries(set)) out.push({ path, mode: mode ?? "100644", type: "blob", sha: blob(content) });
  return { root, entries: out.sort((a, b) => a.path.localeCompare(b.path)) };
}
function listing(): Entry[] {
  const { root, entries } = repository(files);
  assert.equal(root, TREE);
  return entries;
}
const signature = "-----BEGIN PGP SIGNATURE-----\n\nc3ludGhldGlj\n-----END PGP SIGNATURE-----\n";
const payload = `tree ${TREE}\nauthor Synthetic <synthetic@example.test> 1700000000 +0000\ncommitter Synthetic <synthetic@example.test> 1700000000 +0000\n\nsynthetic commit`;
const commitJson = (change: Record<string, unknown> = {}) => Buffer.from(JSON.stringify({ sha: COMMIT, tree: { sha: TREE }, verification: { verified: true, payload, signature }, ...change }));
// `git hash-object -t commit` of the same tree with author -0700, committer +0530 and no signature.
const UNSIGNED = "c1235d2ff8bb8e35cd5be8706591796812355122";
const unsignedJson = (change: Record<string, unknown> = {}) => Buffer.from(JSON.stringify({ sha: UNSIGNED, tree: { sha: TREE }, parents: [{ sha: COMMIT }],
  author: { name: "Synthetic Author", email: "author@example.test", date: "2023-11-14T22:13:20Z" },
  committer: { name: "Synthetic Committer", email: "committer@example.test", date: "2023-11-14T23:13:20Z" },
  message: "synthetic unsigned commit", verification: { verified: false, reason: "unsigned", payload: null, signature: null }, ...change }));
const treeJson = (entries = listing(), change: Record<string, unknown> = {}) => Buffer.from(JSON.stringify({ sha: TREE, tree: entries, truncated: false, ...change }));
const PATHS = ["a/b/c.txt", "a/d.txt", "bin/run", "a/missing.txt", "missing/dir/file", "a-b/inside"];

test("the commit object and every tree on the way to a pinned file are checked against their git hashes", () => {
  assert.equal(verifyCommitObject(COMMIT, commitJson()), TREE);
  const blobs = verifyTreeListing(TREE, treeJson(), PATHS);
  assert.deepEqual(Object.fromEntries(blobs), {
    "a/b/c.txt": blob("one\n"), "a/d.txt": blob("two\n"), "bin/run": blob("#!/bin/sh\n"),
    "a/missing.txt": null, "missing/dir/file": null, "a-b/inside": "kind:100644",
  });
  const rejects = (run: () => unknown) => assert.throws(run, /TEE_GUEST_SOURCE_REJECTED/);
  // Commit: altered payload, signature, claimed hash, or no signed payload.
  rejects(() => verifyCommitObject(COMMIT, commitJson({ verification: { payload: payload.replace("synthetic commit", "other"), signature } })));
  rejects(() => verifyCommitObject(COMMIT, commitJson({ verification: { payload, signature: signature.replace("c3l", "c3m") } })));
  rejects(() => verifyCommitObject("b".repeat(40), commitJson()));
  rejects(() => verifyCommitObject(COMMIT, commitJson({ verification: { verified: false, payload: null, signature: null } })));
  rejects(() => verifyCommitObject(COMMIT, Buffer.from("not json")));
  // A genuine unsigned commit cannot be rebuilt exactly from API fields, so it is rejected
  // without any search; oversized signed fields are rejected before hashing.
  rejects(() => verifyCommitObject(UNSIGNED, unsignedJson()));
  rejects(() => verifyCommitObject(COMMIT, commitJson({ verification: { payload: payload + "x".repeat(65536), signature } })));
  rejects(() => verifyCommitObject(COMMIT, commitJson({ verification: { payload, signature: signature + "x".repeat(16384) } })));
  // Tree: substituted, added, removed or relocated entries, truncation or another root.
  const entries = listing();
  const swap = (path: string, sha: string) => entries.map(e => e.path === path ? { ...e, sha } : e);
  rejects(() => verifyTreeListing(TREE, treeJson(swap("a/b/c.txt", blob("other\n"))), PATHS));
  rejects(() => verifyTreeListing(TREE, treeJson(swap("a/b", "0".repeat(40))), PATHS));
  rejects(() => verifyTreeListing(TREE, treeJson([...entries, { path: "a/extra", mode: "100644", type: "blob", sha: blob("x") }]), PATHS));
  rejects(() => verifyTreeListing(TREE, treeJson(entries.filter(e => e.path !== "a/d.txt")), PATHS));
  rejects(() => verifyTreeListing(TREE, treeJson(entries.map(e => e.path === "a/d.txt" ? { ...e, mode: "100755" } : e)), PATHS));
  rejects(() => verifyTreeListing(TREE, treeJson([...entries, entries.find(e => e.path === "a0")!]), PATHS));
  rejects(() => verifyTreeListing(TREE, treeJson(entries, { truncated: true }), PATHS));
  rejects(() => verifyTreeListing("f".repeat(40), treeJson(), PATHS));
  rejects(() => verifyTreeListing(TREE, treeJson(entries.map(e => e.path === "a0" ? { ...e, path: "../a0" } : e)), PATHS));
  // The object kind comes from the authenticated mode: an API type that disagrees, for a
  // directory or a leaf, is rejected rather than turning a present file into an absence.
  const retype = (path: string, type: string) => entries.map(e => e.path === path ? { ...e, type } : e);
  rejects(() => verifyTreeListing(TREE, treeJson(retype("a/d.txt", "tree")), PATHS));
  rejects(() => verifyTreeListing(TREE, treeJson(retype("a/b", "blob")), PATHS));
  rejects(() => verifyTreeListing(TREE, treeJson(retype("bin/run", "commit")), PATHS));
  // Malformed names, ids and modes.
  rejects(() => verifyTreeListing(TREE, treeJson(entries.map(e => e.path === "a0" ? { ...e, path: "a0\0x" } : e)), PATHS));
  rejects(() => verifyTreeListing(TREE, treeJson(swap("a0", blob("four\n").toUpperCase())), PATHS));
  rejects(() => verifyTreeListing(TREE, treeJson(entries.map(e => e.path === "a0" ? { ...e, mode: "100664" } : e)), PATHS));
  rejects(() => verifyTreeListing(TREE, treeJson(entries.map(e => e.path === "a0" ? { ...e, path: "a//0" } : e)), PATHS));
  // Size, entry-count and per-directory caps apply before any sorting or hashing.
  rejects(() => verifyTreeListing(TREE, Buffer.concat([treeJson(), Buffer.alloc(MAX_TREE_BYTES, 0x20)]), PATHS));
  const filler = (count: number, dir: (i: number) => string) => Array.from({ length: count }, (_, i) => ({ path: `${dir(i)}f${i}`, mode: "100644", type: "blob", sha: "1".repeat(40) }));
  rejects(() => verifyTreeListing(TREE, treeJson([...entries, ...filler(MAX_TREE_ENTRIES, i => `d${i % 8}/`)]), PATHS));
  rejects(() => verifyTreeListing(TREE, treeJson([...entries, ...filler(MAX_DIRECTORY_ENTRIES, () => "a/")]), PATHS));
});

test("only a name missing from a verified directory is absent; other entry kinds never match a reviewed file", () => {
  // Authentic trees in which a pinned file became a symlink, and a pinned directory a file.
  const symlink = repository({ ...files, "a/d.txt": { content: "b/c.txt", mode: "120000" } });
  const flattened = repository({ "a-b": files["a-b"]!, a0: files.a0!, "bin/run": files["bin/run"]!, a: { content: "not a directory\n" } });
  const fromSymlink = verifyTreeListing(symlink.root, Buffer.from(JSON.stringify({ sha: symlink.root, tree: symlink.entries, truncated: false })), PATHS);
  assert.equal(fromSymlink.get("a/d.txt"), "kind:120000");
  assert.equal(fromSymlink.get("a/missing.txt"), null);
  const fromFile = verifyTreeListing(flattened.root, Buffer.from(JSON.stringify({ sha: flattened.root, tree: flattened.entries, truncated: false })), PATHS);
  assert.equal(fromFile.get("a/b/c.txt"), "kind:100644");
  assert.equal(fromFile.get("a/missing.txt"), "kind:100644");
  assert.equal(fromFile.get("missing/dir/file"), null);
  // Neither counts as the reviewed absence of a file.
  const absent: ConfinementReview = { revisions: [{ commit: "3".repeat(40), blobs: { "a/missing.txt": null, "a/d.txt": blob("two\n") } }],
    criteria: [{ id: "C5", paths: ["a/missing.txt"], status: "partial", detail: "" }, { id: "C2", paths: ["a/d.txt"], status: "meets", detail: "" }] };
  assert.deepEqual(statuses(assessGuestConfinement({ blobs: fromFile, profile: CONFINEMENT_PROFILE }, absent)), { C5: "unknown", C2: "unknown" });
  assert.deepEqual(statuses(assessGuestConfinement({ blobs: fromSymlink, profile: CONFINEMENT_PROFILE }, absent)), { C5: "partial", C2: "unknown" });
});

const review: ConfinementReview = {
  revisions: [
    { commit: "1".repeat(40), blobs: { "a/b/c.txt": blob("one\n"), "a/d.txt": blob("two\n"), "bin/run": blob("#!/bin/sh\n"), "a/missing.txt": null } },
    { commit: "2".repeat(40), blobs: { "a/b/c.txt": blob("one, revised\n"), "a/d.txt": blob("two, revised\n"), "bin/run": blob("#!/bin/sh\n"), "a/missing.txt": blob("new\n") } },
  ],
  criteria: [
    { id: "C1", paths: ["a/b/c.txt", "a/d.txt"], status: "partial", detail: "synthetic partial" },
    { id: "C2", paths: ["a/b/c.txt", "bin/run"], status: "meets", detail: "synthetic meets" },
    { id: "C3", paths: ["a/missing.txt"], status: "fails", detail: "synthetic fails" },
  ],
};
const statuses = (criteria: { id: string; status: string }[]) => Object.fromEntries(criteria.map(c => [c.id, c.status]));

test("criteria keep their reviewed status only while all their files equal one reviewed revision", () => {
  const source = verifyTreeListing(TREE, treeJson(), PATHS);
  const reviewed = assessGuestConfinement({ blobs: source, profile: CONFINEMENT_PROFILE }, review);
  assert.deepEqual(statuses(reviewed), { C1: "partial", C2: "meets", C3: "fails" });
  assert.match(reviewed[1]!.detail, /synthetic meets \(source matches the review of cvmimage 1111111\)/);
  // A changed file makes its criteria unknown; a met criterion reports a possible regression.
  const changed = new Map(source).set("bin/run", blob("#!/bin/bash\n"));
  const after = assessGuestConfinement({ blobs: changed, profile: CONFINEMENT_PROFILE }, review);
  assert.deepEqual(statuses(after), { C1: "partial", C2: "unknown", C3: "fails" });
  assert.match(after[1]!.detail, /^possible regression; changed since review: bin\/run; reviewed as meets$/);
  // A newly present file differs from the revision that lacked it.
  assert.equal(assessGuestConfinement({ blobs: new Map(source).set("a/missing.txt", blob("other\n")), profile: CONFINEMENT_PROFILE }, review)[2]!.status, "unknown");
  // Files from two reviewed revisions are a combination nobody reviewed.
  const mixed = assessGuestConfinement({ blobs: new Map(source).set("a/d.txt", blob("two, revised\n")), profile: CONFINEMENT_PROFILE }, review);
  assert.equal(mixed[0]!.status, "unknown");
  assert.match(mixed[0]!.detail, /combination that was not reviewed/);
  // A missing source or another runtime profile establishes nothing.
  for (const input of [{ profile: CONFINEMENT_PROFILE }, { blobs: source, profile: "other-profile" }, { blobs: new Map(), profile: CONFINEMENT_PROFILE }]) {
    assert.deepEqual(new Set(assessGuestConfinement(input, review).map(c => c.status)), new Set(["unknown"]));
  }
});

test("the shipped review covers C1–C9 as reviewed, and rates I3 even when the source matches", () => {
  assert.deepEqual(CONFINEMENT_REVIEW.criteria.map(c => c.id), Object.keys(ISOLATION_CRITERIA));
  assert.deepEqual(statuses(CONFINEMENT_REVIEW.criteria as never), { C1: "partial", C2: "meets", C3: "fails", C4: "fails", C5: "partial", C6: "fails", C7: "partial", C8: "meets", C9: "fails" });
  for (const revision of CONFINEMENT_REVIEW.revisions) {
    assert.match(revision.commit, /^[a-f0-9]{40}$/);
    for (const criterion of CONFINEMENT_REVIEW.criteria) for (const path of criterion.paths) {
      assert.ok(Object.hasOwn(revision.blobs, path), `${revision.commit} pins ${path}`);
      const value = revision.blobs[path];
      assert.ok(value === null || /^[a-f0-9]{40}$/.test(value ?? ""));
    }
    const criteria = assessGuestConfinement({ blobs: new Map(Object.entries(revision.blobs)), profile: CONFINEMENT_PROFILE });
    assert.deepEqual(statuses(criteria), statuses(CONFINEMENT_REVIEW.criteria as never));
    const security = { route: "tinfoil-direct", provider: "Tinfoil", cpuVerified: true, code: 1 as const, host: 1 as const, gpu: 1 as const, egress: 2 as const, isolationCriteria: criteria, observed: [] };
    assert.equal(isolationLevel(security), 3);
  }
});

test("guest source lookups are persisted only once verified", async () => {
  const urls = { commit: `https://api.github.com/repos/tinfoilsh/cvmimage/git/commits/${COMMIT}`, tree: `https://api.github.com/repos/tinfoilsh/cvmimage/git/trees/${TREE}?recursive=1` };
  const serve = (bodies: Partial<Record<"commit" | "tree", Buffer | number>> = {}) => {
    const requests: string[] = [];
    const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input); requests.push(url);
      assert.equal(init?.body, undefined); assert.equal(init?.redirect, "error");
      const which = url === urls.commit ? "commit" : url === urls.tree ? "tree" : undefined;
      assert(which, `Unexpected ${url}`);
      const body = bodies[which] ?? (which === "commit" ? commitJson() : treeJson());
      return typeof body === "number" ? new Response("unavailable", { status: body }) : new Response(new Uint8Array(body));
    }) as typeof globalThis.fetch;
    return { fetch, requests };
  };
  const signal = AbortSignal.timeout(30000);
  const first = serve();
  assert.equal((await loadGuestSource({ commit: COMMIT, signal, fetch: first.fetch, paths: PATHS })).get("a/d.txt"), blob("two\n"));
  assert.deepEqual(first.requests, [urls.commit, urls.tree]);
  for (const failure of [serve({ tree: 503 }), serve({ commit: 404 }), serve({ tree: treeJson(listing().slice(1)) }), serve({ commit: commitJson({ sha: "a".repeat(40) }) })]) {
    await assert.rejects(loadGuestSource({ commit: COMMIT, signal, fetch: failure.fetch, paths: PATHS }), /TEE_GUEST_SOURCE_(UNAVAILABLE|REJECTED)/);
  }
  await assert.rejects(loadGuestSource({ commit: "main", signal, fetch: serve().fetch, paths: PATHS }), /TEE_GUEST_SOURCE_REJECTED/);

  await mkdir(".scratch/work", { recursive: true });
  const dir = await mkdtemp(resolve(".scratch/work/guest-source-"));
  try {
    const entry = (url: string) => join(dir, createHash("sha256").update(url).digest("hex"));
    const rejected = serve({ tree: treeJson(listing().slice(1)) });
    await assert.rejects(loadGuestSource({ commit: COMMIT, signal, fetch: rejected.fetch, persistentCacheDir: dir, paths: PATHS }));
    assert.deepEqual(await readdir(dir), [], "Nothing is persisted before verification.");
    await loadGuestSource({ commit: COMMIT, signal, fetch: serve().fetch, persistentCacheDir: dir, paths: PATHS });
    assert.deepEqual((await readdir(dir)).sort(), [entry(urls.commit), entry(urls.tree)].map(p => p.slice(dir.length + 1)).sort());
    const warm = serve(), other = ["a/b/c.txt"];
    assert.equal((await loadGuestSource({ commit: COMMIT, signal, fetch: warm.fetch, persistentCacheDir: dir, paths: other })).get("a/b/c.txt"), blob("one\n"));
    assert.deepEqual(warm.requests, [], "A new process reuses verified lookups.");
    await writeFile(entry(urls.tree), treeJson(listing().slice(1)));
    const poisoned = serve();
    await loadGuestSource({ commit: COMMIT, signal, fetch: poisoned.fetch, persistentCacheDir: dir, paths: ["a/d.txt"] });
    assert.deepEqual(poisoned.requests, [urls.tree], "A persisted lookup that fails its check is fetched again.");
  } finally { await rm(dir, { recursive: true, force: true }); }
});

const host = "test-inf1.tinfoil.containers.tinfoil.dev";
const workerFetch: typeof globalThis.fetch = async () => Response.json({ device_evidence: Buffer.from('{"items":[]}').toString("base64"), crypto_material: Buffer.from(JSON.stringify({ items: [
  { id: "tls", format: "https://tinfoil.sh/key/spki-fp-sha256/v1", data: "a".repeat(64) },
  { id: "hpke", format: "https://tinfoil.sh/key/x25519-hpke/v1", data: "b".repeat(64) },
] })).toString("base64") });
const build = (repo: string, extra: Record<string, unknown>) => ({ repo, platform: "tdx", machinePolicy: "tdx-test-prod", hostLevel: 1, runtimeConfig: { gpus: 1, configDigest: "config", profile: CONFINEMENT_PROFILE },
  containerBuild: { imageDigest: "image" }, codeFreshness: new Date().toISOString(), platformFreshness: new Date().toISOString(),
  digest: "workload", platformDigest: "platform", cvmManifestDigest: "manifest", ...extra } as any);

const appraise = (load: typeof loadGuestSource, extra: Record<string, unknown> = { cvmCommit: "c".repeat(40) }, signal = AbortSignal.timeout(5000)) =>
  appraiseWorker({ model: "glm-5-3", host, signal, policy: parsePolicy("public-builds-trust-host,egress=metadata,gpu=unchecked"), evidenceFetch: workerFetch,
    verifyArtifacts: async options => build(options.repo, extra), loadGuestSource: load });
const unknownOnly = (criteria?: readonly { status: string }[]) => assert.deepEqual(new Set(criteria!.map(c => c.status)), new Set(["unknown"]));
const until = async (done: () => boolean) => { for (let i = 0; i < 200 && !done(); i++) await new Promise(r => setTimeout(r, 5)); assert.ok(done()); };

test("a slow guest source never delays or rejects an otherwise eligible worker", async () => {
  const reviewed = new Map(Object.entries(CONFINEMENT_REVIEW.revisions[1]!.blobs));
  const slow = () => (async () => { await new Promise(r => setTimeout(r, 250)); return reviewed; }) as typeof loadGuestSource;
  // A release witness 100 ms from expiry, and a caller that gives up after 100 ms.
  const nearExpiry = new Date(Date.now() - 7 * 86400000 + 100).toISOString();
  const witness = await appraise(slow(), { cvmCommit: "c".repeat(40), codeFreshness: nearExpiry });
  unknownOnly(witness.security.isolationCriteria);
  const hurried = await appraise(slow(), undefined, AbortSignal.timeout(100));
  unknownOnly(hurried.security.isolationCriteria);
  // A failing lookup is equally harmless.
  unknownOnly((await appraise(async () => { throw new Error("synthetic outage"); })).security.isolationCriteria);
});

test("verifying an oversized or invalid GitHub tree in the background does not delay GPU appraisal or admission", async () => {
  const urls = { commit: `https://api.github.com/repos/tinfoilsh/cvmimage/git/commits/${COMMIT}`, tree: `https://api.github.com/repos/tinfoilsh/cvmimage/git/trees/${TREE}?recursive=1` };
  const wide = (count: number, directories = 0) => Buffer.from(JSON.stringify({ sha: TREE, truncated: false, tree: [
    ...Array.from({ length: directories }, (_, d) => ({ type: "tree", mode: "040000", sha: "2".repeat(40), path: `d${d}` })),
    ...Array.from({ length: count }, (_, i) => ({ type: "blob", mode: "100644", sha: "1".repeat(40),
      path: `${directories ? `d${i % directories}/` : ""}example-file-${String(i).padStart(8, "0")}` })),
  ] }));
  // The reviewer's ~3.4 MB tree, a tree at the entry and per-directory caps, and the genuine synthetic one.
  const atCaps = wide(MAX_TREE_ENTRIES - 4, 4);
  assert.ok(atCaps.length <= MAX_TREE_BYTES && (MAX_TREE_ENTRIES - 4) / 4 <= MAX_DIRECTORY_ENTRIES);
  for (const tree of [wide(31000), atCaps, treeJson()]) {
    const requested: string[] = [];
    const evidenceFetch = (async (input: RequestInfo | URL) => {
      const url = new URL(String(input));
      if (url.hostname === "api.github.com") {
        requested.push(url.href);
        return new Response(new Uint8Array(url.href === urls.commit ? commitJson() : tree));
      }
      return Response.json({ device_evidence: Buffer.from(JSON.stringify({ items: [{ id: "gpu0", kind: "gpu", vendor: "nvidia",
        format: "https://tinfoil.sh/format/nvidia-gpu-evidence/v1", evidence: { nonce: url.searchParams.get("nonce"), arch: "BLACKWELL", evidence: report(0) } }] })).toString("base64"),
      crypto_material: Buffer.from(JSON.stringify({ items: [
        { id: "tls", format: "https://tinfoil.sh/key/spki-fp-sha256/v1", data: "a".repeat(64) },
        { id: "hpke", format: "https://tinfoil.sh/key/x25519-hpke/v1", data: "b".repeat(64) },
      ] })).toString("base64") });
    }) as typeof globalThis.fetch;
    // A release witness 100 ms from expiry, and a 20 ms GPU verifier.
    const result = await appraiseWorker({ model: "glm-5-3", host, signal: AbortSignal.timeout(3000), policy: parsePolicy("public-builds,egress=metadata"), evidenceFetch,
      verifyGpus: async ({ nonce }) => { await new Promise(r => setTimeout(r, 20)); return verdict([{ ...claim(0), eat_nonce: nonce }]); },
      verifyArtifacts: async options => build(options.repo, { cvmCommit: COMMIT, codeFreshness: new Date(Date.now() - 7 * 86400000 + 100).toISOString() }) });
    assert.equal(result.security.gpu, 1);
    assert.equal(result.security.workerGeneration, "classic");
    unknownOnly(result.security.isolationCriteria);
    await until(() => requested.includes(urls.tree));
  }
});

test("criteria come from a source already verified in this process, fetched once in the background", async () => {
  const reviewed = CONFINEMENT_REVIEW.revisions[1]!;
  let calls = 0, finish!: () => void;
  const gate = new Promise<void>(resolve => { finish = resolve; });
  const load = (async options => { calls++; assert.equal(options.commit, "c".repeat(40)); await gate; return new Map(Object.entries(reviewed.blobs)); }) as typeof loadGuestSource;
  // Concurrent candidates share one lookup and report unknown while it runs.
  const first = await Promise.all([appraise(load), appraise(load), appraise(load)]);
  for (const { security } of first) unknownOnly(security.isolationCriteria);
  assert.equal(calls, 1);
  finish();
  await until(() => guestSourceNow({ commit: "c".repeat(40), load }) !== undefined);
  const later = (await appraise(load)).security;
  assert.deepEqual(statuses(later.isolationCriteria as never), statuses(CONFINEMENT_REVIEW.criteria as never));
  assert.equal(isolationLevel(later), 3);
  assert.equal(calls, 1);
  // A changed engine-confinement file in the verified source is reported, not trusted.
  const engine = "tinfoil/internal/containers/containers.go";
  const regressed = (async () => new Map(Object.entries(reviewed.blobs)).set(engine, "d".repeat(40))) as typeof loadGuestSource;
  await appraise(regressed);
  await until(() => guestSourceNow({ commit: "c".repeat(40), load: regressed }) !== undefined);
  const c2 = (await appraise(regressed)).security.isolationCriteria!.find(c => c.id === ("C2" as IsolationCriterionId))!;
  assert.equal(c2.status, "unknown");
  assert.match(c2.detail, /possible regression; changed since review: .*containers\.go/);
  // A failed lookup is not retried on every request; no authenticated commit starts none.
  let failures = 0;
  const failing = (async () => { failures++; throw new Error("synthetic outage"); }) as typeof loadGuestSource;
  await appraise(failing);
  await until(() => failures === 1);
  await new Promise(r => setTimeout(r, 10));
  unknownOnly((await appraise(failing)).security.isolationCriteria);
  assert.equal(failures, 1);
  let started = 0;
  unknownOnly((await appraise((async () => { started++; return new Map(); }) as typeof loadGuestSource, {})).security.isolationCriteria);
  assert.equal(started, 0);
});
