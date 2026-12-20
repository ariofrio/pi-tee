# Security model

A policy names who you trust and sets admission thresholds. Levels describe what the client verified for the current request. Unchecked properties receive the weakest level; the weakest component that holds plaintext or a serving key determines each route-wide level. Routes without verified CPU evidence are outside this model.

Verified means hardware/manufacturer signatures checked by the client, or output of code verified at A1. Claims assembled by code below A1 cannot establish complete serving coverage or handling limits. Intel, AMD and NVIDIA as manufacturers, your machine, Pi and enabled local code are always trusted. Physical attacks on the serving host are outside the model.

## Levels

| Axis | Values, strongest to weakest | Verified meaning |
| --- | --- | --- |
| A: code | `public-release`, `fixed-private`, `provider-controlled` | A1 identifies publicly logged releases from pinned repositories and workflows, including the guest, configuration, runtime and key-custody chain. A2 pins all plaintext-capable private code but cannot inspect its behavior. A3 cannot establish which serving code runs or whether it changes. |
| H: host | `current`, `outdated-firmware`, `stale` | H1 binds CPU evidence to the client's fresh nonce and checks local firmware floors. H2 is fresh but below those floors, or cannot establish them. H3 checks evidence without a fresh nonce or local floors. |
| G: GPU | `verified`, `gaps`, `unchecked` | G1 authenticates every serving GPU, complete serving coverage, CPU-hashed evidence, local floors, and SPT or Blackwell MPT. G2 retains authenticity, freshness, confidential mode and complete coverage but permits documented gaps. G3 lacks complete serving evidence. |
| X: handling | `none`, `metadata`, `any` | X1 permits no egress or plaintext storage. X2 permits only fixed-destination authorization metadata, without body egress or storage. X3 cannot establish such limits. |
| B: build | `reproduced-off-github`, `reproduced`, `publisher-workflow`, `signed` | B1 reproduces off GitHub; B2 reproduces through an already trusted party on GitHub; B3 checks the named publisher workflow and hosted runner, including its endorsed engine artifacts; B4 checks a repository's signed release tag without checking workflow or runner. |
| S: review | `pinned`, `window`, `none` | S1 adds independent approval and pins; S2 requires a review interval in the public signing log; S3 imposes neither. |
| I: isolation (report-only) | `separated`, `confined`, `trusted-code` | I1 meets every [isolation criterion](#isolation). I2 meets C1, C2, C3, C7 and C8: kernel confinement of plaintext and key holders is established, but full separation of decrypting and network-facing code is not. I3 is everything else: the client cannot establish confinement independently of trusted code, which does not mean confinement is absent. |

Weights count as code when executed. Downloading data-only weights does not by itself imply A3; executable loaders, configuration changes and key custody must be assessed. The admitted Tinfoil runtime rejects remote model code. Output correctness is outside the contract.

G2 gaps are unranked: Hopper PPCIe with unattested NVSwitches, nonce-only CPU–GPU association, or signed, unrevoked firmware below local floors. G1/G2 require fresh CPU evidence and complete serving coverage. CPU-only plaintext components meet any GPU threshold. [Hardware policy](reference/hardware-policy.md) owns exact floors; valid collateral can still lag a new revocation.

B3 and S3 are the only implemented build/review admission refinements. Public code trusts its named publishers, workflow writers and accepted build processes to authorize compatible updates automatically. Public evidence enables auditing; it cannot guarantee safe publisher behavior or detection before an authorized malicious release runs. The [Tinfoil serving contract](contracts/tinfoil-public-builds.md) declares its authorities, recipients and update rules.

<a id="isolation"></a>

X says what may leave under the contract; I says whether that limit holds if plaintext- or network-facing code is compromised, for example through a parsing bug or a malicious dependency. I credits enforcement that the publisher ships in the measured image. It does not defend against a malicious publisher, who can release an image without it. Each criterion must be established from measured, publicly built artifacts, so routes below A1 or without verified CPU evidence are I3, and a criterion that is not established counts as not met:

| # | Criterion |
| --- | --- |
| C1 | Enumerated exposure: the measured input policy admits one listener port, served by the TLS front, with no shell, SSH, debug API or console. Every non-inference endpoint has a fixed response schema and none is gated by unmeasured credentials. |
| C2 | Engine network confinement: the engine can reach only the decrypting component, with all capabilities dropped and no-new-privileges. |
| C3 | Kernel-enforced destinations for every long-running plaintext or key holder: an empty network namespace, or named destinations enforced by an egress component that pins SNI and certificate. An IP set does not qualify for a shared CDN. |
| C4 | Separate front and gateway: the network-facing TLS process holds no body key, and the body-decrypting process has no network. |
| C5 | Metadata channel: request-derived outbound requests have a fixed schema without the body, go to measured destinations, and are sent by a component that never holds body plaintext. |
| C6 | Key custody: each serving private key is readable only by the component that uses it. |
| C7 | Non-IP channels: plaintext and key holders cannot open vsock or other host channels. |
| C8 | No unmeasured input can widen C1–C7. |
| C9 | No runtime control path, such as a container runtime API, from a network-capable process into plaintext holders after boot. |

I is reported, never an admission threshold or tie-breaker; `isolation=` is not a policy setting. No route is I1 or I2 today. [Tinfoil's criteria](providers/tinfoil.md#isolation).

## Admission and selection

The four positions name provider/host trust; complete defaults and forced combinations live in the [policy reference](reference/policy.md). If a trusted host is the provider or colludes with it, a host-trusting public-build position effectively trusts both. Status reports this caveat.

A route must meet every threshold. Qualifying routes are compared by code, then host, GPU and handling. Build/review constrain admission, not tie-breaking; isolation does neither. Public code can therefore outrank stronger hardware on provider-controlled code. The [evidence evaluator](../packages/core/src/evidence.ts) uses the same predicates to plan supported checks and rate authenticated results. A plan can filter candidates but supplies no request evidence. A functional qualification, where required, is a separate gate; it cannot raise a level. Failed or unavailable candidates never relax policy or authorize content transmission.

[NEAR](providers/nearai.md#routes-and-admission) appraises Gateway and deprecated Direct concurrently, preferring Gateway on equal levels. Only sessions admitted in time compete: if either route exceeds its [budget](providers/nearai.md#discovery-and-diagnosis), the other can win with H2 even when the slower route might have established H1 later. `host=current` still rejects H2. Equal ratings do not imply identical credential exposure: Gateway receives the API key over WebPKI for prompt-free evidence and metadata before socket approval; Direct requires approval first. Automatic comparison can expose the key to Gateway even when Direct wins. Failure on one route cannot authorize the other, and a dispatched request is never replayed.

Every plaintext/key recipient counts, including routers, sidecars, KMS, secret services, other workloads sharing a key and downstream engines. A signature with shared custody cannot establish exclusive serving-instance identity. [Implemented routes](providers.md) disclose their actual gaps and credential exceptions.

`verifier=local` is the default. For [legacy GPU reports](reference/hardware-policy.md#nvidia-gpus), opt-in NRAS authenticates NVIDIA's overall and detached device tokens, then applies the same mode, coverage, count, freshness, certificate/reference and firmware checks. It adds trust in service keys, insiders and appraisal policy; discloses GPU identity and attestation timing to NVIDIA; and depends on service availability. A remote verdict alone cannot qualify a route. [Settings and no-effect cases](reference/policy.md#forced-values-and-categories).

`appraisal=per-request` is the default. Opt-in `appraisal=reuse` lets classic Tinfoil public requests reuse an accepted worker appraisal within its admission expiry; their levels then describe that earlier appraisal, not evidence fresh for the request. [What it weakens](reference/policy.md#appraisal-reuse). [V3 gateway](providers/tinfoil.md#public-workers) appraisals are never reused. An authenticated route requiring local GPU appraisal keeps that requirement through [composition](../packages/core/src/security.ts): unchecked policies, NRAS and G3 cannot satisfy it.

## Status and commitments

`/<provider> status` shows the position, thresholds, permitted trust, actual levels including I and each established isolation criterion, computed gaps, observed details and candidate decisions. Before verification, levels are not established. Reports omit credentials, prompts, completions and quote bodies. Manufacturer authentication does not establish a complete safe software inventory or exclusive key custody.

C (commitments) is displayed separately from admission. Contractual retention/training/audit statements do not prove deployed handling or raise a level. [NEAR's dated source/terms record](evidence/nearai/commitments.md) retains the original observations; other provider commitments have not been appraised by these adapters.

Successful public dispatch reports `publicBuildVerification: profile-established` and `closedTrustSet: profile-declared`: checks passed under the declared contract, without an independently proven complete inventory. `independentApproval` and `protectedSession` remain `not-established`. [Protection boundary and obligations](../SECURITY.md).

## Earlier section links

<a id="policy-setting"></a>

See [Policy setting](reference/policy.md).

<a id="forced-values-and-categories"></a>

See [Forced values and categories](reference/policy.md).

<a id="routes-and-selection"></a>

See [Routes and selection](reference/policy.md).

<a id="migration"></a>

See [Migration](reference/policy.md).
