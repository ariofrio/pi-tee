# Tinfoil v3 worker verifier

This offline WASI command checks one attestation-collaterals/v3 worker. It is **not** the [v2/router helper](../tinfoil-public-build/README.md), a GPU verifier or a transport. No command returns keys or authorizes inference. [Serving contract](../../docs/contracts/tinfoil-public-builds.md).

## Input and output

[The adapter](../../packages/tinfoil/src/v3-artifacts.ts) sends a single strict JSON object (64 MiB maximum, 2 MiB envelope). Both modes require the requested model, a new 32-byte lowercase hex nonce, the original envelope and the explicit outdated-host policy. No trust roots, clock override, registry, workflow, alternate repository or arbitrary release file path can be supplied. The host clock is trusted.

- `--inspect` validates the envelope, roles, key and device section formats, CPU challenge and config bindings, CPU policy and local floors, engine and guest provenance and the local config grammar. Its result contains **lookup hints**, not an authorization. No source, registry approval, image bytes or launch reproduction is established at this stage.
- With no arguments the command repeats inspection and requires the [full input](appraise.go): a tagged release's image digest, GitHub attestations response, commit/tree responses and config blob; separate guest and deployed-engine commit/tree responses; OCI manifest and image config; kernel and selected IGVM. All binary fields, including raw GitHub responses and blobs, use base64. No redirects, refs or precomputed digests are trusted as proof. Success returns sanitized artifact identifiers, hardware tier, GPU **count** and earliest authenticated expiry, never a GPU verdict. Failure returns a fixed rejection code.

The [source verifier](source.go) reconstructs Git objects under the signed source commit. Unsigned commits are tried with bounded whole-hour time-zone offsets and newline alternatives; unsupported encodings fail, never fall back to the API's tree claim. Git SHA-1 here is the object naming scheme of the authenticated repository. Config matching uses RFC 8785 over the **entire source file**; the hardware binding always uses original measured bytes. [Profiles](profiles.json) constrain fields in addition to that check. Reviewed source object IDs constrain privilege, startup, hardware defaults and guest behavior independently of deployment digests. Changing a relevant file or subtree requires review. A newer config witness does not authorize its image as the deployed engine.

## Dependencies and testing

[Go 1.27.5 and module pins](go.mod), [checksums](go.sum), [finite Sigstore material](trusted_root.json). The module prefix permits the adapter to import the [SDK v0.18.3](https://github.com/tinfoilsh/tinfoil-go/tree/8894c535fb2e8ab1df351bee08198e1b894e47da) internal receipt, policy and quote APIs; it is not an upstream SDK package. Review those interfaces, [pinned public keys](https://github.com/tinfoilsh/tinfoil-go/blob/8894c535fb2e8ab1df351bee08198e1b894e47da/verify/internal/endorsement/signing_keys.go), default time policy, vendor roots and platform status logic again before upgrades. Only the SDK's offline verifier runs, not its discovery, remote configuration authority or inference client.

Run `go vet -mod=readonly ./...` and `go test -mod=readonly ./...` here. The [build](../../scripts/build-wasm-verifiers.mjs) vendors the module and applies the same unused writability-check adaptation as the v2 helper. Follow the [reproducibility procedure](../../docs/procedures/verifier-builds.md) for independent CI, licenses and package checks.
