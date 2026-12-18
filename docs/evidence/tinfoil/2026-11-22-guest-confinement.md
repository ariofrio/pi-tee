# Tinfoil guest confinement review

This record rates Tinfoil's measured guest image against the [isolation criteria](../../security-model.md#isolation) C1–C9 and lists the source files whose blob ids the client pins for each criterion. The pins live in [guest-confinement.ts](../../../packages/tinfoil/src/guest-confinement.ts); [provider behavior](../../providers/tinfoil.md#isolation).

## Scope and method

- **Reviewed:** 2026-11-22. Static review of public [tinfoilsh/cvmimage](https://github.com/tinfoilsh/cvmimage) source at `platform-v0.1.0` ([`57c02da`](https://github.com/tinfoilsh/cvmimage/tree/57c02daf868f5f95692c42e0cfe557df2b61b5f0)) and `platform-v0.1.15` ([`ba6affd`](https://github.com/tinfoilsh/cvmimage/tree/ba6affd593d6ef561b4cdf4765f7acf0f70247b0)), under the configuration pi-tee's `tinfoil-vllm-v1` runtime profile admits (client baseline [c1418ff](https://github.com/ariofrio/pi-tee/tree/c1418ffd863f2cd47205e3b1c8ba2ab7d7ece487)). The guest image is built at `vX.Y.Z` tags; `ba6affd` is guest `v0.14.19` plus one platform-endorsement commit, so their pinned files are identical.
- **Scope:** services that can see request plaintext, see serving keys or reach the network: PID 1, boot, shim, container manager, egress service, the container runtime and the engine container.
- **Not done:** nothing was run on Tinfoil hardware, no live guest's ruleset or process tree was observed, and Tinfoil's systems were not probed. The engine image, NVIDIA user space, Docker/containerd/runc and the kernel beyond its policy fragment were not reviewed for listeners or egress.

## Ratings

Both reviewed revisions rate the same. Links point at `ba6affd`.

| # | Status | Basis |
| --- | --- | --- |
| C1 | partial | The measured input chain admits only TCP 443 and ICMP; the production image has no shell, SSH, debug API or console, and the profile's exact command line excludes debug mode. The metrics endpoints are gated by an unmeasured operator key. [nftables.conf](https://github.com/tinfoilsh/cvmimage/blob/ba6affd593d6ef561b4cdf4765f7acf0f70247b0/image/rootfs/etc/nftables.conf), [shim endpoints](https://github.com/tinfoilsh/cvmimage/blob/ba6affd593d6ef561b4cdf4765f7acf0f70247b0/tinfoil/cmd/shim/api.go#L273-L288), [metrics key](https://github.com/tinfoilsh/cvmimage/blob/ba6affd593d6ef561b4cdf4765f7acf0f70247b0/tinfoil/internal/config/config.go#L85) |
| C2 | meets | The engine runs in its own network namespace on a closed bridge whose only peer is the shim, with all capabilities dropped, a read-only root and no-new-privileges; new connections from the bridge into the guest are dropped and forwarding defaults to drop. [containers.go](https://github.com/tinfoilsh/cvmimage/blob/ba6affd593d6ef561b4cdf4765f7acf0f70247b0/tinfoil/internal/containers/containers.go#L479-L512), [container firewall](https://github.com/tinfoilsh/cvmimage/blob/ba6affd593d6ef561b4cdf4765f7acf0f70247b0/tinfoil/internal/firewall/containers.go#L36-L102) |
| C3 | fails | The measured `output` chain is `policy accept` with no rules, and the shim and root daemons share the host network namespace. [nftables.conf](https://github.com/tinfoilsh/cvmimage/blob/ba6affd593d6ef561b4cdf4765f7acf0f70247b0/image/rootfs/etc/nftables.conf#L48-L50) |
| C4 | fails | One shim process terminates TLS, holds the HPKE key, decrypts request bodies and validates credentials over the network. [EHBP decryption](https://github.com/tinfoilsh/cvmimage/blob/ba6affd593d6ef561b4cdf4765f7acf0f70247b0/tinfoil/cmd/shim/api.go#L266-L271) |
| C5 | partial | The per-request key validation sends a fixed schema without the body to a measured default destination, but the shim that sends it also holds body plaintext. [key.go](https://github.com/tinfoilsh/cvmimage/blob/ba6affd593d6ef561b4cdf4765f7acf0f70247b0/tinfoil/internal/key/key.go#L11-L14), [validation request](https://github.com/tinfoilsh/cvmimage/blob/ba6affd593d6ef561b4cdf4765f7acf0f70247b0/tinfoil/internal/key/online/verify.go#L41-L60) |
| C6 | fails | Both serving private keys sit in a root-owned directory that every root-UID service can read. [setup.go](https://github.com/tinfoilsh/cvmimage/blob/ba6affd593d6ef561b4cdf4765f7acf0f70247b0/tinfoil/internal/pid1/runtime/setup.go#L144), [hardened filesystem view](https://github.com/tinfoilsh/cvmimage/blob/ba6affd593d6ef561b4cdf4765f7acf0f70247b0/tinfoil/internal/pid1/hardening/filesystems_linux.go#L89-L115) |
| C7 | partial | The shim's seccomp filter allows only IPv4/IPv6 sockets, but the root daemons are unrestricted and the kernel enables virtio-vsock. [hardening.go](https://github.com/tinfoilsh/cvmimage/blob/ba6affd593d6ef561b4cdf4765f7acf0f70247b0/tinfoil/internal/pid1/hardening/hardening.go#L148-L154), [kernel policy](https://github.com/tinfoilsh/cvmimage/blob/ba6affd593d6ef561b4cdf4765f7acf0f70247b0/kernel/config.d/10-tinfoil-cvm-policy.config#L165-L167) |
| C8 | meets | Under the profile, which rejects widening configuration fields, unmeasured external configuration sets only the domain, network address/gateway, credentials, the metrics key and operational metadata (metrics labels and the repository/tag for the attestation-collateral lookup, whose result the client checks independently); only the metrics key touches C1. [external config](https://github.com/tinfoilsh/cvmimage/blob/ba6affd593d6ef561b4cdf4765f7acf0f70247b0/tinfoil/cmd/boot/config.go), [runtime profile](../../../tools/tinfoil-public-build/runtime.go) |
| C9 | fails | The container manager keeps the Docker API socket, which allows exec into the engine, and can open IPv4/IPv6 sockets. [hardening.go](https://github.com/tinfoilsh/cvmimage/blob/ba6affd593d6ef561b4cdf4765f7acf0f70247b0/tinfoil/internal/pid1/hardening/hardening.go#L138-L142) |

The rating is I3: C2 and C8 meet, which is short of I2's C1, C2, C3, C7 and C8.

## Pinned files

A criterion keeps its rating only while every file below equals the same file at one reviewed revision. Files that differ between the revisions are `tinfoil/cmd/pid1/main.go`, `tinfoil/cmd/shim/{api,main,attestation_socket,collaterals}.go`, `tinfoil/cmd/boot/{cpuattest,keyserver,main,secrets}.go`, `tinfoil/go.mod`, `tinfoil/internal/key/key.go`, `tinfoil/internal/key/online/verify.go`, `tinfoil/internal/attestationmaterial/{client,request}.go` (`request.go` is absent at `57c02da`) and the kernel policy fragment.

| # | Files |
| --- | --- |
| C1 | `image/rootfs/etc/nftables.conf`, `image/rootfs/usr/share/nvidia/nvswitch/fabricmanager.cfg`, `tinfoil/internal/firewall/inbound.go`, `tinfoil/cmd/pid1/main.go`, `tinfoil/cmd/shim/{api,tunnel}.go`, `tinfoil/internal/auth/bearer.go`, `tinfoil/internal/metrics/{metrics,prometheus}.go`, `tinfoil/internal/config/config.go`, `tinfoil/cmd/containers/main.go` |
| C2 | `image/rootfs/etc/nftables.conf`, `image/rootfs/etc/docker/daemon.json`, `tinfoil/cmd/containers/main.go` (invokes the manager), `tinfoil/internal/containers/{containers,firewall}.go` (container setup and firewall setup), `tinfoil/internal/firewall/{containers,nft}.go` (rule generation and installation), `tinfoil/internal/containernet/network.go` |
| C3 | `image/rootfs/etc/{nftables.conf,resolv.conf}`, `tinfoil/cmd/pid1/main.go`, `tinfoil/internal/pid1/hardening/hardening.go`, `tinfoil/internal/egress/egress.go`, `tinfoil/cmd/egress/main.go` |
| C4 | `tinfoil/cmd/pid1/main.go`, `tinfoil/cmd/shim/{main,api,upstream}.go` |
| C5 | `tinfoil/cmd/shim/{main,api,collaterals}.go`, `tinfoil/internal/key/key.go`, `tinfoil/internal/key/online/verify.go`, `tinfoil/internal/attestationmaterial/{client,request}.go`, `tinfoil/go.mod` (pins the shim's default destinations) |
| C6 | `tinfoil/cmd/pid1/main.go`, `tinfoil/internal/pid1/runtime/setup.go`, `tinfoil/internal/pid1/hardening/{hardening,filesystems_linux}.go`, `tinfoil/cmd/boot/{cert,identity}.go`, `tinfoil/internal/boot/paths.go`, `image/rootfs/etc/passwd` |
| C7 | `tinfoil/cmd/pid1/main.go`, `tinfoil/internal/pid1/hardening/{hardening,seccomp_linux_amd64}.go`, `kernel/config.d/10-tinfoil-cvm-policy.config`, `image/rootfs/etc/docker/daemon.json` |
| C8 | Every reader of the external configuration and its loader: `tinfoil/cmd/boot/{auth,auth_custom,cert,config,cpuattest,identity,keyserver,main,models,network_ready,secrets,volumes}.go`, `tinfoil/cmd/containers/main.go`, `tinfoil/cmd/shim/{api,main,attestation_socket,collaterals}.go`, `tinfoil/internal/boot/paths.go`, `tinfoil/internal/config/{bounds,config}.go`, `tinfoil/internal/containers/containers.go`, `tinfoil/internal/device/topology.go`, `tinfoil/internal/metrics/{metrics,prometheus}.go`, `tinfoil/internal/secretstore/handoff.go` and `tinfoil/go.mod`, plus pi-tee's own `tinfoil-vllm-v1` profile |
| C9 | `tinfoil/cmd/pid1/main.go`, `tinfoil/internal/pid1/hardening/hardening.go`, `tinfoil/cmd/containers/main.go`, `tinfoil/internal/containers/containers.go` |

Pinning proves only that these files equal what was reviewed. A change elsewhere, such as a new service started from an unpinned file or a dependency bump outside `go.mod`'s direct requirements, is not detected.

## Applicability on 2026-12-18

Comparing each guest tag's blob ids with `git ls-tree` in a local clone of cvmimage (and, for the two marked †, with the client's own GitHub lookup). The commits of `v0.14.17` and `v0.15.5` are unsigned, so the client reports all nine criteria unknown for them whatever their files; the other tags' commits are signed.

| Guest | Pinned files match the review for | Differ for |
| --- | --- | --- |
| `v0.14.19` † | all nine | none |
| `v0.14.15`, `v0.14.18` | C1–C4, C6, C7, C9 | C5, C8 |
| `v0.14.17`, `v0.14.16` | C2, C3, C6, C9; C7 on `v0.14.17` | C1, C4, C5, C8; C7 on `v0.14.16` |
| `v0.14.20` | C2 | the rest |
| `v0.11.0`, `v0.14.13`, `v0.15.5`, `v0.15.9`, `v0.15.10` † | none | all nine, including C2 |

The current runtime profile rejects the live releases for other reasons ([release drift](2026-11-07-release-drift.md)), so no admitted route currently shows these statuses. Every guest rates I3 either way.

## Limits

- The review is of source, not of running guests. It assumes the publisher's build turns this source into the measured image, which is the existing A1/B3 trust.
- The engine's vsock denial (C7) assumes Docker 29.6.2's default seccomp profile omits `AF_VSOCK`; the vendored copy was not checked. Whether hosts attach a vsock device is host-chosen.
- The client rebuilds a commit object from GitHub's verification payload, which exists only for signed commits, and requires it to hash to the authenticated commit. GitHub's API omits an unsigned commit's time-zone offsets, so unsigned commits, such as `v0.14.17`'s, report every criterion unknown.

Written by Claude.
