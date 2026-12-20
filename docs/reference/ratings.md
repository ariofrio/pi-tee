# Live ratings JSON

From a clean [checkout](../../CONTRIBUTING.md), use Node 24 for ordinary checks. **To include [qualified Tinfoil v3 gateways](../providers/tinfoil.md#public-workers), use exactly Node 26.15.0 on Linux x64 with locked Pi 1.0.4.** Put that Node and its npm first on `PATH` for installation, build and sampling. Keep runtime security defaults. Standalone ratings check the installed peers and runtime, not a Pi CLI host. A v3 sample provides no usable transport and cannot authorize inference. Both stream methods require the checkout’s own Pi CLI, including for custom provider registrations. Other runtimes cannot start v3 worker appraisal. [Runtime limits](support-limits.md).

Example including v3:

```sh
ulimit -c 0
node -e 'if (process.version !== "v26.15.0" || process.platform !== "linux" || process.arch !== "x64") process.exit(1)' || exit 1
npm ci --ignore-scripts
npm run ratings -- --out ratings.json
```

From another project, use `npm --prefix /path/to/pi-tee run ratings -- --out "$PWD/ratings.json"`. Relative output paths are relative to the pi-tee checkout. The destination directory must exist. The script builds the workspace, checks for tracked code changes, and atomically replaces the file. No prompt, chat request or NRAS call is made. **This is a live network operation**: expect the [providers' usual discovery and appraisal disclosures](../providers.md), including any credentials required for that step, collateral lookups, caches and the Privatemode manifest admission journal.

Set each adapter's API key in the command environment or in a private dotenv file (mode 0600). Environment values take precedence. The CLI does not use Pi login state.

| Provider ID | Variable | File |
| --- | --- | --- |
| `tinfoil` | `TINFOIL_API_KEY` | `~/.config/secrets/tinfoil` |
| `nearai` | `NEARAI_API_KEY` | `~/.config/secrets/nearai` |
| `chutes` | `CHUTES_API_KEY` | `~/.config/secrets/chutes` |
| `privatemode` | `PRIVATEMODE_API_KEY` | `~/.config/secrets/privatemode` |

The normal API-key preflight applies even when the route does not send the key until inference. Privatemode requires a key for its live catalog; the shipped snapshot is never substituted. Leave `PI_PRIVATEMODE_MANIFEST_MODE` and `PI_PRIVATEMODE_MANIFEST_PATH` unset to use the adapter's shipped authority. The report ignores `PI_TEE_POLICY`; it never changes a running Pi session.

Exit **0** means the report was written, including any rejected or unavailable routes. **2** means a partial report was written: check `catalogErrors` and missing credentials. **1** means a setup, build or output failure; do not use any old file. A provider outage, rate limit or verification failure can yield zero admissions even on exit 0.

## Schema version 1

The top-level object has integer `schemaVersion`, pi-tee Git SHA `commit`, UTC `startedAt` and `finishedAt`, `defaultPolicy`, `catalogErrors` (array of `{provider, error}` for failed or empty discovery) and `rows`. Reject unknown versions. Each row represents one **provider × live model ID × registered route**. Use these three fields together as the key; don't infer admission for other routes, even for the same model.

| Field | Meaning |
| --- | --- |
| `provider`, `model`, `route` | Strings. Provider and route IDs come from the adapter. Model IDs come from the validated live catalog **before** chat/tool, TEE, transport and allowlist filters. Treat IDs as untrusted text. |
| `admitted` | Boolean. A real session passed appraisal and the pre-dispatch checks in this run. Its transport was disposed without inference. No guarantee of a successful dispatch. |
| `tier1` | Boolean. The admitted sample also meets the shipped `public-builds,egress=metadata` default, **including build and review**. Use this field, not the provider name, the policy used to collect evidence or a reconstruction from four levels. |
| `levels` | Object with integer `A`, `H`, `G`, `X`, `I` (1–3, [meanings](../security-model.md)), or `null` without authenticated route evidence. An authenticated policy rejection can retain levels; never count a rejected row as admitted. |
| `policy` | [Policy string](policy.md) for the final sample or preflight. |
| `mostPermissivePolicy`, `tightestPolicy` | Weakest admitting sampling mode and tightest derived admitting thresholds for the observed sample. Evaluate both on authenticated evidence and its mode requirements, never on the planning estimate. The weakest is `trust-provider-and-host` if allowed, otherwise the checked `trust-provider-and-host,host=outdated-firmware,gpu=gaps`. Both are strings or both `null` on failure. These are policy evaluations, not additional live runs. |
| `checkedAt`, `evidenceAt` | UTC ISO 8601 timestamps. Row completion, and client evidence check time (admission timestamp when supplied, otherwise appraisal completion). The latter is `null` without levels. |
| `error` | `null` on approval; otherwise the structured failure below. |
| `attempts` | Ordered failed attempts, each `{policy, error}`, including earlier failures if a separate fresh sample later qualified. |

An error contains the pi-tee route or preflight `code`, inner pi-tee `cause` code or `null`, and `upstream` (fixed `class` and optional HTTP `status`, or `null`). Unclassified failures use the same generic rejection as route selection. No exception messages, evidence bodies, credentials, endpoint notes or provider text are copied. `reason` distinguishes `TEE_MODEL_UNAVAILABLE` at the adapter catalog filter (`catalog`), provider allowlist (`availableModelIds`) or per-route membership (`route.modelIds`, including discovery lists); otherwise it is `null`. A missing cause means the adapter exposed no more specific safe code.

## Optional evidence (schema version 2)

Add `--evidence` alongside `--out` to request version 2. Without it the CLI still writes version 1. Version 2 adds an `evidence` object to each row and to each failed attempt. It uses exactly the same samples, not additional probes. There is no backfill from old levels. Consume only versions you understand.

- `eligibility.blocked` names the first identified gate (`model`, `transport`, `credential`, `route`, `mode`, `profile`, `suite` or `runtime`), otherwise null. A null gate alone is not qualification. `generation` identifies the authenticated worker path where known. A functional suite authorizes a specific path to be tried; its receipt is not current security evidence.
- `appraisal` is `not_run` for an identified preflight stop, `incomplete` when no authenticated result can be reported, `rejected` for an explicit verifier-stage rejection without a complete assessment, `policy_rejected` for retained authenticated rejection evidence or `authenticated` for a successful sample. Check `admitted` and `tier1` on the row, not just these labels. Do not merge attempts.
- `axes` maps A, H, G, X, B, S and I to a numeric `level` (null if not established or inapplicable) and `criteria` keyed by check. A status is `verified`, `failed` (an explicit negative), `unverified` (insufficient evidence), `unsupported` (no reviewed checker on this path), `not_checked` or `not_applicable`. An unsupported check says nothing about what the provider might offer. An interrupted appraisal without stage information leaves checks `unverified`, not `not_checked`. No evidence bytes, provider strings or session identifiers appear in this projection.

For example, `G.criteria.devices` describes the reports presented, `deviceCommitment` a CPU commitment, `devicePolicy` the checked device policy and `servingInventory` complete coverage. A commitment to a provider-supplied list does not establish that list is complete. A CPU policy rejection can reflect authentication or configuration as well as floors, so `cpuPolicy: failed` alone does not establish a failed firmware floor. A router or Coordinator can establish `H.criteria.cpuBinding` and `componentFloors` without establishing `servingFreshness` or serving `hostFloors`. A public component release or an image binding is not `A.criteria.publicClosure`. Handling, build, review and isolation have separate checks. See the [derivation](../../packages/core/src/evidence.ts) and [security model](../security-model.md).

## Sampling

[Discovery and appraisal](../../packages/core/src/provider.ts) use each adapter's real catalog parser, preflight and session opener. The [report](../../scripts/ratings.ts) samples routes independently, even a fallback normally skipped when its preferred route qualifies. The supported checks determine preflight eligibility and whether to attempt checked GPU sampling. They cannot supply or cap a result after appraisal. Rows are not route-selection decisions.

For GPU-capable routes the first sample permits H2/G2 so the local GPU checks actually run. The returned security must pass the mode actually used. A route requiring local GPU appraisal cannot pass the unchecked mode; for v3 the adapter also enforces current hosts and verified GPUs on each pick, so a checked sample can meet Tier 1. On other routes a separate permissive sample can admit G3 after rejection, not by reinterpreting the failed evidence. An authenticated device-section commitment alone does not establish report coverage. When GPU verification is skipped, coverage is `not_checked`. No such retry is made for failed checks known to require checked-only appraisal, missing credentials, unavailable models or transports, explicit eligibility blocks, cancellation or upstream failures. G3-only routes start with the permissive policy. [Admission](../../packages/core/src/security.ts) evaluates the same observed evidence against the default. I is report-only. This is a point-in-time sample, not a fleet survey or authorization to reuse a session.

When a checked-only path fails, the report preserves the checked attempt rather than trying an ineligible unchecked mode. A router CPU policy rejection is not a downstream worker verdict. During [v3 release discovery](../../packages/tinfoil/src/v3-artifacts.ts), a config naming a different image cannot match. If all examined files are excluded this way, `TEE_CONFIG_WITNESS_UNAVAILABLE` reports a missing compatible candidate in the bounded search, not proof that no release exists. A possible match must still pass the entire verifier. When no candidate verifies, source rejection takes precedence over signature rejection, config rejection and ordinary delivery misses, in that order. Terminal failures such as cancellation and quota responses still stop the search immediately. A source rejection alone does not identify which checkout failed.

One route is sampled at a time, with a ten-minute outer deadline per attempt and the adapters' own shorter limits. The CLI spaces Chutes evidence requests by at least 2.05 seconds, observes AMD KDS and Chutes retry delays, and caps anonymous GitHub API calls at 60 per run or the smaller reported remaining budget. If AMD KDS or the Chutes API returns HTTP 429 without a valid `Retry-After`, the CLI stops calling that host for the rest of the run, including queued requests. The original failure retains HTTP 429; locally blocked calls report `rate-limited` without an HTTP status. Do not run competing scans on the same account or IP. A budget exhausted mid-run can leave later rows unavailable.
