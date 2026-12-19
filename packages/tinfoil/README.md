# pi-tinfoil

Tinfoil extension for Pi 1.0.4 with native API-key login, model discovery, streamed chat, tools, reasoning, usage and cancellation. Packages are unpublished; use the locked Node 24 [checkout/quick start](https://github.com/ariofrio/pi-tee/blob/main/docs/quick-start.md). Each extension loads its own provider dependencies and shared `pi-tee-core`.

From the checkout:

```sh
npm ci --ignore-scripts
npm run check
PI_TEE_POLICY=public-builds,egress=metadata \
  node_modules/.bin/pi -e packages/tinfoil/dist/extension.js
```

The workspace [ratings report](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/ratings.md) samples routes independently and retains fixed inner public-build failure codes, not helper output.

Use `/login tinfoil`; Pi's stored key wins over `TINFOIL_API_KEY`. `/logout` removes it. `/tinfoil status`, `/tinfoil models refresh` and `/tinfoil policy <setting>` use the [shared command contract](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/commands-settings.md). Policy changes abort active requests and are session-only.

The [v3 worker profile](https://github.com/ariofrio/pi-tee/blob/main/docs/contracts/tinfoil-public-builds.md#v3-worker-candidates) is a **qualification checkpoint**. Both routes discover chat candidates, but v3 dispatch is disabled pending live qualification and independent review. A catalog entry, public config receipt or successful CPU/build check does not release credentials or a prompt. [V3 gateway selection](https://github.com/ariofrio/pi-tee/blob/main/docs/providers/tinfoil.md#billing-gateway) requests fresh replica evidence without caller credentials, prompts or cache hints. The gateway sees the model and prior opaque labels; anonymous selection cannot guarantee caller eligibility. No reseal or resend. Systemic or ambiguous verification failures stop selection. Selection checks elapsed time even if timers are delayed. See [runtime limits and the Node 26 qualification target](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/support-limits.md). The [owner-only delivery cache](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/commands-settings.md) lets new Pi processes reverify public Git proofs and a previously matched release witness without repeating anonymous GitHub API lookups. It never caches approval or extends freshness. A REST cooldown blocks misses, not re-verification of warm proofs. Without POSIX ownership checks or built-in SQLite, v3 uses memory only.

Public direct/gateway can be A1/H1/G1/X2/B3/S3 after checks; the router is A3/H3/G3/X3 and requires `trust-provider-and-host`. Only the SEV-SNP router may use the authenticated CPU family's canonical `-dev` machine policy, and only when it is no weaker than its same-release `-prod` counterpart. Direct and gateway workers still require `-prod`. `/tinfoil status` shows the router's machine label and component H level, or the verifier's rejection code. All three routes are I3 on the report-only isolation axis. Gateway replay/truncation remain disclosed. Read the [provider guide](https://github.com/ariofrio/pi-tee/blob/main/docs/providers/tinfoil.md) for admitting policies, exact credentials/plaintext recipients and diagnosis; [policy](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/policy.md) defines syntax/migration. Catalogs and earlier runs never authorize a new request.

These protections cover this provider's dispatches. Local code and other Pi providers/tools can transmit conversation plaintext. [Security boundary](https://github.com/ariofrio/pi-tee/blob/main/SECURITY.md), [runtime/response limits](https://github.com/ariofrio/pi-tee/blob/main/docs/reference/support-limits.md), [qualification evidence](https://github.com/ariofrio/pi-tee/blob/main/docs/evidence/README.md).

Library API: `createTinfoilProvider()` from `pi-tinfoil`; `dist/extension.js` is the Pi entry point. Fresh tarballs may resolve different SDK dependencies and require separate qualification.

Written by Codex.

## Earlier section links

<a id="policy-and-direct-workers"></a>

See [Policy and direct workers](https://github.com/ariofrio/pi-tee/blob/main/docs/providers/tinfoil.md).

<a id="billing-gateway"></a>

See [Billing gateway](https://github.com/ariofrio/pi-tee/blob/main/docs/providers/tinfoil.md).

<a id="router-and-reporting"></a>

See [Router and reporting](https://github.com/ariofrio/pi-tee/blob/main/docs/providers/tinfoil.md).
