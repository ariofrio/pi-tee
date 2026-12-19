# Commands and settings

Replace `<provider>` with `nearai`, `tinfoil`, `chutes` or `privatemode`.

| Command | Behavior |
| --- | --- |
| `/login <provider>` | Pi secret prompt and native credential storage; no browser OAuth |
| `/logout <provider>` | Pi removes the stored credential |
| `/<provider> status` | Actual request levels, trust, gaps, observations and route choice; never credentials or content |
| `/<provider> policy <setting>` | Same [policy grammar](policy.md); provider-only, aborts active requests, session-only |
| `/<provider> models` | Inspect model discovery |
| `/<provider> models refresh` | Force catalog refresh; Privatemode uses the native credential |
| `/nearai models all` / `/nearai models tee` | Session visibility choice; labeled non-TEE entries still cannot dispatch |

| Environment | Meaning |
| --- | --- |
| `PI_TEE_POLICY` | Shared initial policy; omitted uses `public-builds,egress=metadata` |
| `NEARAI_API_KEY`, `TINFOIL_API_KEY`, `CHUTES_API_KEY`, `PRIVATEMODE_API_KEY` | Provider credential fallback; Pi's stored key wins |
| `PI_TEE_OFFLINE=1` | Skip startup discovery; does not authorize offline evidence or inference |
| `PI_NEARAI_MODEL_VISIBILITY=tee` / `all` | Default TEE-only visibility versus labeled full catalog |
| `PI_PRIVATEMODE_MANIFEST_MODE=release-attested` / `hard-pin` / `logged-cdn` | [Manifest admission](../providers/privatemode.md#manifest-admission); release-attested is default |
| `PI_PRIVATEMODE_MANIFEST_PATH` | Selects hard-pin when mode is unset; local bytes captured at first admission; incompatible with other modes |

Pi stores model snapshots with four-hour freshness checks. Failed refresh keeps the previous models; direct endpoint availability is adapter-owned and is not persisted in snapshots. Catalog timestamps do not extend evidence expiry. Model capabilities, prices and TEE labels are provider claims.

Classic Tinfoil verification caches authenticated immutable artifacts and deterministic helper results in memory, plus verified GitHub API lookups in an owner-only `pi-tee/github-metadata` directory under absolute `$XDG_CACHE_HOME` or `~/.cache`: two for the build chain, and the guest source commit and file tree for [isolation status](../providers/tinfoil.md#isolation). NVIDIA's signed reference manifests (RIMs) from GPU appraisals NVIDIA's verifier accepted are kept in memory for up to an hour; every appraisal still verifies their signatures and checks their certificates' revocation online. Tinfoil does not cache CPU challenges, GPU evidence or revocation, keys or witness acceptance separately; opt-in [`appraisal=reuse`](policy.md#appraisal-reuse) keeps whole accepted appraisals in memory until shortly before their admission expiry.

For [qualified v3 gateways](../providers/tinfoil.md#public-workers), `appraisal=reuse` never skips a fresh appraisal. The [Tinfoil v3 cache](../../packages/tinfoil/src/v3-cache.ts) uses `pi-tee/tinfoil-v3` under the same root. It stores public guest and engine Git proofs and successful config witnesses (release tag and digest, public config file, Git proof and Sigstore bundle). A hashed selector can reveal which public configuration was checked. The proof is a lookup hint, not authorization: the [verifier](../../tools/tinfoil-v3/appraise.go) checks it against the fresh envelope and policy each time. No tag pages, signed download links, registry tokens, worker evidence, endpoint keys, freshness approvals or verdicts are stored. The cache records an anonymous REST backoff deadline, not response headers. Relative delays start when the response arrives. Competing writers keep the longest active deadline, capped at one hour per response. A reader that detects replacement rechecks the deadline. If the file keeps changing for three reads, it skips that REST attempt. Warm proofs can still be reverified during backoff.

Use a trusted local POSIX path with atomic rename and working file locks. V3 skips disk access without POSIX ownership checks or built-in SQLite. A symlink, unsafe permissions or I/O error disables the affected lookup or write. Directories are created with mode 700 and files with 600. A short [SQLite exclusive lock](https://www.sqlite.org/lockingv3.html) serializes publication, not downloads or verification. Process exit releases it; the next writer can replace an interrupted [staging file](support-limits.md#payload-and-lifetime-bounds). If the lock stays busy, the process keeps its local hints and cooldown but skips the disk update. Never remove the lock or cache directory while in use. Deleting a stopped cache loses the hints and cooldown, not the authority or policy. A cold check needs anonymous [GitHub REST quota](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api#primary-rate-limit-for-unauthenticated-users); no GitHub token is used.

NEAR, Chutes and Privatemode share a local [Intel collateral cache](hardware-policy.md#intel-tdx) in `pi-tee/intel-pcs` under absolute `$XDG_CACHE_HOME` or `~/.cache`. NEAR also uses a separate [AMD collateral cache](hardware-policy.md#amd-sev-snp) in `pi-tee/amd-kds` under the same root. The caches store public manufacturer inputs and freshness metadata, not reports, credentials or verdicts. Intel FMSPCs reveal platform families; AMD VCEKs and selectors identify individual chips and their reported TCBs.

Without POSIX ownership checks (including native Windows) or the runtime’s built-in SQLite module, pi-tee skips disk access for both caches. It can still share downloads across overlapping appraisals and within a NEAR comparison.

Use a trusted local cache root with owner-only directories and regular files (created 700/600), atomic rename and working file locks. A writer holds a [SQLite exclusive lock](https://www.sqlite.org/lockingv3.html) on an empty file; process exit releases the lock. Unsafe permissions, lock failure or a failed disk write rejects appraisal. Never remove a live lock file.

When saving responses, pi-tee drops expired or refresh-due bodies and keeps the newest that fit the [size limit](support-limits.md). Eviction never removes a rollback floor. Once a cache fills its 128 receipt slots, pi-tee fetches new selectors on demand without storing their bodies or learning floors for them. Existing selectors still enforce and advance their floors.

Two checksummed receipt files record the verified editions, issuance times and digests binding response bytes to fetch times. A missing or inconsistent receipt or damaged response causes a fresh fetch and verification against surviving floors. These files tolerate single-file damage, not a hostile local account: losing or restoring both receipts can reset the learned floors. Checksums cannot detect deliberate rewriting or a whole-directory rollback across restarts.

Privatemode's admission journal is `pi-tee/privatemode/manifest-admissions.jsonl` under `$XDG_STATE_HOME` (default `~/.local/state`), with new directories/files at 700/600. It records digests, sources and time, without credentials/content/quotes.

[Removed variables and policy migration](policy.md#migration). Live harness settings belong in [validation procedures](../procedures/live-validation.md).
