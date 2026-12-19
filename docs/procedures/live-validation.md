# Live validation

Run required offline checks first. Existing outcomes live in the [evidence index](../evidence/README.md). Use the locked client/dependencies, synthetic capped prompts and an isolated credential store. Live inference is opt-in and billable; documentation edits do not require a new paid run.

The [Pi harness](../../scripts/live-pi.ts) loads the native extension, checks stored-key precedence, streamed text/usage, Unicode tools/follow-up, reasoning and RPC cancellation. Load only the needed credential into its process:

```sh
PI_TEE_POLICY=public-builds,egress=metadata node --env-file=/path/to/private/tinfoil.env \
  --import tsx scripts/live-pi.ts tinfoil deepseek-v4-1-flash --public-builds
PI_TEE_POLICY=trust-provider-and-host,host=current node --env-file=/path/to/private/nearai.env \
  --import tsx scripts/live-pi.ts nearai z-ai/glm-5.3-flash --gateway
PI_TEE_POLICY=trust-provider-and-host,host=current node --env-file=/path/to/private/chutes.env \
  --import tsx scripts/live-pi.ts chutes Qwen/Qwen3.8-27B-TEE
PI_TEE_POLICY=trust-provider-and-host,code=fixed-private node --env-file=/path/to/private/privatemode.env \
  --import tsx scripts/live-pi.ts privatemode gpt-oss-120b
```

Bun reads TypeScript directly: replace `node --env-file=... --import tsx` with `bun --env-file=...`. To test a compiled runtime, set `PI_TEE_LIVE_PI_BINARY` to an absolute Pi binary. This override is unavailable for automatic production Tinfoil runs and v3 pins. For NEAR, omit route flags to exercise automatic comparison. `--gateway` and `--direct` pin Gateway and [deprecated Direct](../providers/nearai.md#routes-and-admission) respectively and assert the picked route and observed levels for each assistant message.

## Tinfoil worker qualification

For every automatic production Tinfoil run and every v3 pin, run from the locked checkout root and **unset** `PI_TEE_LIVE_PI_BINARY` (even an empty override is rejected). This applies even when the model is omitted or outside the v3 list: the child resolves a fresh catalog. The harness checks its default `dist/cli.js` against the installed peer before reading the key and launches it with the current Node executable. For v3 use Node 26.15.0 on Linux x64 with locked Pi 1.0.4 for both processes. Both stream methods [check the actual CLI host](../reference/support-limits.md) before v3 selection, at handoff and before sending, regardless of provider registration. Record the runtime, disable core dumps (`ulimit -c 0` on supported shells) and retain runtime security defaults. A [native WASM failure was observed on Node 24.22.1](../reference/support-limits.md); a crash is a stop, not permission to repeat an uncertain dispatch.

`--public-builds` alone exercises the default extension with automatic selection and the caller’s policy. `--public-builds-candidate` tests an isolated adapter. These are functional checks only: neither produces a pinned qualification receipt.

For **all Tinfoil stages**, the [probe](../../scripts/live-pi-probe.ts) guards native provider registration before either stream method runs. The parent-selected provider and model must match the child’s resolved model and a unique catalog entry. Substring matches on an ID or display name and custom fallback IDs are insufficient. Both methods share one invocation per stage. Only tools may invoke the provider a second time, after one expected Unicode echo call, matching successful execution and the exact echo result. Disabling tools alone does not prevent unsolicited follow-ups.

Missing or ambiguous observations, blocked requests and extra invocations fail the stage. The [offline CLI controls](../../tests/live-pi-cli.test.ts) exercise catalog drift, invocation limits and valid functional stages; the [launcher controls](../../tests/tinfoil-host.test.ts) also exercise the real extension and isolated candidate. These checks are not new live evidence.

A pinned run requires exactly one route and one generation. V3 is limited to the [compiled gateway scope](../../packages/tinfoil/src/worker-profile.ts). [Recorded stages](../evidence/tinfoil/2026-12-19-v3-gateway.md) are not permission to repeat them. Command shape for a separately authorized run:

```sh
PI_TEE_POLICY=public-builds,egress=metadata node --env-file=/path/to/private/tinfoil.env \
  --import tsx scripts/live-pi.ts tinfoil "$AUTHORIZED_MODEL" --public-builds --gateway --v3
```

For classic qualification use `--classic` and the authorized `--direct` or `--gateway` pin. Neither pin enables a worker generation. Unset `PI_TINFOIL_ROUTE` and `PI_TINFOIL_POLICY`; omit them from the private file too. The harness rejects a missing or different `PI_TEE_POLICY` before reading the API key. The pinned adapter rejects mismatched authenticated worker generations before sending. Every assistant dispatch, including the Unicode tool follow-up and RPC cancellation, must also report the selected route, verifier generation and A1/H1/G1/X2, with billing gateway disclosure only on the gateway path. A model name, discovery metadata or matching levels alone cannot establish v3.

### Reading a pinned run

For full and partial pinned runs the probe emits a bounded `OBSERVED` summary before checking the stage result. A verified dispatch needs one ordered provider start, payload callback, response callback (HTTP 200), Pi response hook with the same dispatch number and provider terminal, plus the corresponding assistant terminal. Tools require two dispatches, one successful synthetic execution and the exact marker in the final assistant reply after execution. Route, generation, levels and disclosure must match on each pick. A verified dispatch does not by itself establish successful tool use, reasoning, usage or cancellation.

- `modelMatch` records an exact match without exposing identifiers. `blocked` means the guard rejected that invocation before entering the provider, not that the stage had no earlier invocations.
- `pick` is `verified`, `mismatch`, `none` (an explicit unpicked decision), or `unknown`. Missing, overlapping or stale observations cannot establish a pick. A payload callback happens **before** final request validation. Neither a pick nor a callback proves a send.
- `status` is the response callback's status class. The SDK can reject an HTTP error without invoking that callback. `upstream` classifies a single recorded upstream cause, which can also involve evidence delivery. On a failed dispatch, `upstreamHttp` records its integer HTTP status (400–599) only when the report is current, the status matches the class and the failure trace agrees with the assistant terminal. Otherwise it is `unknown`. Read it alongside `pick`: neither the class nor the number identifies the responsible service or establishes a send. This diagnostic does not affect qualification or authorize a retry. Earlier class-only receipts cannot establish an exact status.
- `wire: unobserved` means the harness does not count network sends. Missing callbacks, mismatched counts, timeouts or truncated metadata fail qualification; they establish neither no-send nor replay. Stop and investigate rather than retrying.

Earlier receipts cannot establish checks added later: exact child model binding, pre-dispatch limits, per-dispatch Pi hook identity or (for the original tool check) final-turn marker placement. Do not infer a mismatch or an extra send from those gaps.

For an authorized continuation, use the same model, generation, route and exact policy and append **one** of `--completion-only`, `--tools-only`, `--reasoning-only`, or `--cancel-only`. Check earlier receipts first and select only an unattempted stage. Tools and their follow-up form one indivisible stage; if either outcome is uncertain, skip the entire stage. The selector does not deduplicate separate invocations. Partial results never constitute a full suite.

## Cancellation

Append `--cancel-stream` to abort after a live text delta without the full suite's consumption barrier; `--cancel-only` covers cancellation at response headers. Record local acknowledgement separately from remote generation-stop timing, which neither check establishes. The harness removes its temporary credential store and excludes keys/payloads from output.

## Evidence-only checks

For a cross-provider sample, [run the ratings CLI](../reference/ratings.md). Its JSON distinguishes unavailable models, rejected evidence, weaker admissions and default-policy admissions. Check for incomplete discovery before using a result.

Catalog/worker/attestation smokes send no inference: `npm run smoke:catalogs`, `smoke:workers`, `smoke:attestation`, and `smoke:near-gpu`. [Chutes attestation sampler](../../scripts/live-chutes-attestation.ts) requires discovery credentials without inference. Privatemode's real SDK negatives require credentials for bootstrap/key exchange, without inference:

```sh
PI_PRIVATEMODE_LIVE=1 node --env-file=/path/to/private/privatemode.env \
  --import tsx --test tests/privatemode-live.test.ts
```

Record commit/lock/runtime, model/route/population, rejected cases, authenticated versus decoded fields, billing scope, skips and sanitized receipt links. Never publish secrets, raw evidence or transcripts. [Record requirements](../evidence/README.md#recording-and-maintaining-observations).
