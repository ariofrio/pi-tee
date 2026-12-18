package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/tinfoilsh/tinfoil-go/verifier/measurement"
	"github.com/tinfoilsh/tinfoil-go/verifier/policy"
	"github.com/tinfoilsh/tinfoil-go/verifier/provenance"
)

type deployment struct {
	SNP string `json:"snp_measurement"`
	TDX struct {
		RTMR1 string `json:"rtmr1"`
		RTMR2 string `json:"rtmr2"`
	} `json:"tdx_measurement"`
	Shape struct {
		CPUs     int `json:"cpus"`
		MemoryMB int `json:"memory_mb"`
		GPUs     int `json:"gpus"`
		Disks    int `json:"disks"`
	} `json:"vm_shape"`
	// Optional: the SEV-SNP firmware snp_measurement was computed with.
	Firmware *firmware   `json:"firmware,omitempty"`
	Command  string      `json:"cmdline"`
	Hashes   cvmManifest `json:"hashes"`
	Config   string      `json:"config"`
}

type firmware struct {
	SEVSNP *struct {
		Type    string `json:"type"`
		Version string `json:"version"`
		SHA256  string `json:"sha256"`
	} `json:"sev_snp"`
}

func (f *firmware) valid() bool {
	return f == nil || (f.SEVSNP != nil && f.SEVSNP.Type == "ovmf" && stableTag.MatchString(f.SEVSNP.Version) && digestPattern.MatchString(f.SEVSNP.SHA256))
}

// Compare strict decoded fields with the CPU-accepted statement; independent parsers must not select different boot expectations.
func codePredicate(raw []byte, code *provenance.Code) (*deployment, string, error) {
	reject := errors.New("TEE_PUBLIC_BUILD_BINDING_REJECTED")
	var b bundle.Bundle
	if b.UnmarshalJSON(raw) != nil {
		return nil, "", reject
	}
	payload := b.GetDsseEnvelope().GetPayload()
	var statement struct {
		Type          string          `json:"_type"`
		PredicateType string          `json:"predicateType"`
		Subject       json.RawMessage `json:"subject"`
		Predicate     deployment      `json:"predicate"`
	}
	if decodeOne(payload, &statement) != nil || statement.Type != "https://in-toto.io/Statement/v1" ||
		statement.PredicateType != string(measurement.SnpTdxMultiPlatformV1) {
		return nil, "", reject
	}
	p := &statement.Predicate
	if !p.Firmware.valid() || code.Measurement == nil || len(code.Measurement.Registers) != 3 || code.Shape == nil || code.Shape.GPUs == nil ||
		!reflect.DeepEqual(code.Measurement.Registers, []string{p.SNP, p.TDX.RTMR1, p.TDX.RTMR2}) ||
		code.Shape.CPUs != p.Shape.CPUs || code.Shape.MemoryMB != p.Shape.MemoryMB || *code.Shape.GPUs != p.Shape.GPUs || code.Shape.Disks != p.Shape.Disks {
		return nil, "", reject
	}
	return p, digest256(payload), nil
}

// Digest-authenticated deployment bytes must equal that statement predicate, binding runtime/OCI checks to the same CPU workload.
func authenticateDeployment(repo, tag string, raw, releaseBundle []byte) (*provenance.Code, *deployment, string, error) {
	reject := errors.New("TEE_PUBLIC_BUILD_BINDING_REJECTED")
	if requireCodeWorkflow(releaseBundle, repo, tag) != nil {
		return nil, nil, "", reject
	}
	code, err := provenance.AuthenticateCode(releaseBundle, repo, tag, digest256(raw))
	if err != nil {
		return nil, nil, "", reject
	}
	predicate, statementDigest, err := codePredicate(releaseBundle, code)
	var subject deployment
	if err != nil || decodeOne(raw, &subject) != nil || !reflect.DeepEqual(&subject, predicate) {
		return nil, nil, "", reject
	}
	return code, &subject, statementDigest, nil
}

// Own the floored policy copy; never rely on PolicyFor returning shared pointers.
func floorTDXArtifact(artifact *policy.Artifact, identity string) (*policy.Artifact, error) {
	raw, err := json.Marshal(artifact)
	if err != nil {
		return nil, err
	}
	copy, err := policy.Parse(raw)
	if err != nil {
		return nil, err
	}
	name, selected, err := copy.PolicyFor(identity, policy.PlatformTDX)
	if err != nil {
		return nil, err
	}
	if !productionPolicy(name) {
		return nil, errors.New("TEE_CPU_POLICY_REJECTED")
	}
	minimum, err := policy.DecodeHex("minimum", selected.TDX.MinimumTEETCBSVN, 16)
	if err != nil || selected.TDX.TDAttributes != "0000001000000000" || selected.TDX.QEVendorID != "939a7233f79c4ca9940a0db3957f0607" {
		return nil, errors.New("TEE_CPU_POLICY_REJECTED")
	}
	for index, floor := range []byte{3, 1, 2} {
		minimum[index] = max(minimum[index], floor)
	}
	selected.TDX.MinimumTEETCBSVN = hex.EncodeToString(minimum)
	*selected.TDX.MinimumTCBEvaluationDataNumber = max(*selected.TDX.MinimumTCBEvaluationDataNumber, 20)
	copy.Policies[name] = *selected
	return copy, nil
}

// Local SEV-SNP floors per CPU, keyed on the report's authenticated CPUID
// family/model/stepping. AMD has no UpToDate verdict, so these track AMD's
// bulletins and must be raised as AMD publishes fixes:
//   - AMD-SB-3059 (CVE-2026-0462): SNP SPL 0x1E on Genoa (SEV firmware
//     1.3A.4, i.e. API 1.58 build 4), 0x08 on Turin (1.3A.0A, build 10).
//   - AMD-SB-3061 (CVE-2026-40671): microcode 0x0A10115B Genoa B1, 0x0A10125B
//     Genoa B2, 0x0B002176 Turin C1; the microcode SPL is the revision's low
//     byte, as AMD-SB-3027 pairs each revision with its TCB[MICROCODE].
//
// The verifier checks build and API independently and AMD restarted the build
// count at API 1.58, so both come from the same bulletin firmware version.
// Bootloader/TEE/FMC floors come from Tinfoil's SDK before v3 delegated them
// (tinfoil-go 05e8179 verifier/attestation/sev.go); no bulletin since raised them.
type snpFloor struct {
	family string
	build  int
	api    [2]int
	tcb    policy.TCB
}

var snpFloors = map[[3]byte]snpFloor{
	{0x19, 0x11, 0x01}: {"amd-genoa", 4, [2]int{1, 58}, policy.TCB{BlSpl: u8(7), TeeSpl: u8(0), SnpSpl: u8(0x1e), UcodeSpl: u8(0x5b)}},
	{0x19, 0x11, 0x02}: {"amd-genoa", 4, [2]int{1, 58}, policy.TCB{BlSpl: u8(7), TeeSpl: u8(0), SnpSpl: u8(0x1e), UcodeSpl: u8(0x5b)}},
	{0x1a, 0x02, 0x01}: {"amd-turin", 10, [2]int{1, 58}, policy.TCB{FmcSpl: u8(1), BlSpl: u8(1), TeeSpl: u8(1), SnpSpl: u8(0x08), UcodeSpl: u8(0x76)}},
}

func u8(value uint8) *uint8 { return &value }

func raiseTCB(tcb *policy.TCB, floor policy.TCB) {
	for _, pair := range [][2]*uint8{{tcb.FmcSpl, floor.FmcSpl}, {tcb.BlSpl, floor.BlSpl}, {tcb.TeeSpl, floor.TeeSpl}, {tcb.SnpSpl, floor.SnpSpl}, {tcb.UcodeSpl, floor.UcodeSpl}} {
		if pair[0] != nil && pair[1] != nil {
			*pair[0] = max(*pair[0], *pair[1])
		}
	}
}

func versionParts(version string) ([2]int, bool) {
	major, minor, ok := strings.Cut(version, ".")
	a, errA := strconv.Atoi(major)
	b, errB := strconv.Atoi(minor)
	return [2]int{a, b}, ok && errA == nil && errB == nil
}

// Workers and TDX require a production machine policy.
func productionPolicy(name string) bool { return strings.HasSuffix(name, "-prod") }

// Only the authenticated router release may use a development machine.
// Compare the publisher policies in the same parsed artifact, before local
// floors could hide a weaker constraint. Never substitute prod for dev:
// the quote must match the selected policy, including its exact SMT bit.
func routerDevelopmentPolicy(artifact *policy.Artifact, name, family string) bool {
	// The authenticated CPUID selects both canonical names, not a publisher-supplied alias.
	if family == "" || name != family+"-dev" {
		return false
	}
	dev, prod := artifact.Policies[name].SEVSNP, artifact.Policies[family+"-prod"].SEVSNP
	if dev == nil || prod == nil {
		return false
	}

	// policy.Parse validates required pointers and major.minor versions.
	// Normalize only explicitly ordered fields on a value copy. Everything
	// else (including guest policy, IDs and any new fields) must match.
	d := *dev
	if d.PlatformInfo.SMTEnabled && !prod.PlatformInfo.SMTEnabled ||
		*d.MinimumBuild < *prod.MinimumBuild || *d.MinimumGuestSVN < *prod.MinimumGuestSVN ||
		!versionAtLeast(d.MinimumAPIVersion, prod.MinimumAPIVersion) ||
		!versionAtLeast(d.MinimumABIVersion, prod.MinimumABIVersion) ||
		*d.MinimumLaunchMitigationVector&*prod.MinimumLaunchMitigationVector != *prod.MinimumLaunchMitigationVector ||
		*d.MinimumCurrentMitigationVector&*prod.MinimumCurrentMitigationVector != *prod.MinimumCurrentMitigationVector {
		return false
	}
	d.PlatformInfo.SMTEnabled = prod.PlatformInfo.SMTEnabled
	d.MinimumBuild, d.MinimumGuestSVN = prod.MinimumBuild, prod.MinimumGuestSVN
	d.MinimumAPIVersion, d.MinimumABIVersion = prod.MinimumAPIVersion, prod.MinimumABIVersion
	d.MinimumLaunchMitigationVector = prod.MinimumLaunchMitigationVector
	d.MinimumCurrentMitigationVector = prod.MinimumCurrentMitigationVector
	return normalizeTCB(&d.MinimumTCB, prod.MinimumTCB) &&
		normalizeTCB(&d.MinimumLaunchTCB, prod.MinimumLaunchTCB) && reflect.DeepEqual(&d, prod)
}

func versionAtLeast(value, minimum string) bool {
	v, ok := versionParts(value)
	m, valid := versionParts(minimum)
	return ok && valid && (v[0] > m[0] || v[0] == m[0] && v[1] >= m[1])
}

// FMC must be present on both or neither. Compare each SPL independently.
func normalizeTCB(dev *policy.TCB, prod policy.TCB) bool {
	if (dev.FmcSpl == nil) != (prod.FmcSpl == nil) || dev.FmcSpl != nil && *dev.FmcSpl < *prod.FmcSpl ||
		*dev.BlSpl < *prod.BlSpl || *dev.TeeSpl < *prod.TeeSpl || *dev.SnpSpl < *prod.SnpSpl || *dev.UcodeSpl < *prod.UcodeSpl {
		return false
	}
	dev.FmcSpl, dev.BlSpl, dev.TeeSpl = prod.FmcSpl, prod.BlSpl, prod.TeeSpl
	dev.SnpSpl, dev.UcodeSpl = prod.SnpSpl, prod.UcodeSpl
	return true
}

// snpCPU reads CPUID family/model/stepping (report version 3+, offsets
// 0x188-0x18A) from the report bytes quote.Authenticate verified.
func snpCPU(reportBase64 string) ([3]byte, error) {
	report, err := base64.StdEncoding.DecodeString(reportBase64)
	if err != nil || len(report) != 0x4a0 || binary.LittleEndian.Uint32(report[0:4]) < 3 {
		return [3]byte{}, errors.New("TEE_CPU_POLICY_REJECTED")
	}
	return [3]byte{report[0x188], report[0x189], report[0x18a]}, nil
}

// SEV-SNP: the publisher's floors, raised to the local per-CPU floors, and
// AMD's document-carried CRL govern firmware. Independently require a
// production policy (or, in router mode, a development policy no weaker than
// it) for a non-debug, non-migratable guest at VMPL0 on released firmware.
func floorSNPArtifact(artifact *policy.Artifact, identity string, cpu [3]byte, router bool) (*policy.Artifact, error) {
	return snpArtifactPolicy(artifact, identity, cpu, true, router)
}

func baseSNPArtifact(artifact *policy.Artifact, identity string, cpu [3]byte, router bool) (*policy.Artifact, error) {
	return snpArtifactPolicy(artifact, identity, cpu, false, router)
}

func snpArtifactPolicy(artifact *policy.Artifact, identity string, cpu [3]byte, floors, router bool) (*policy.Artifact, error) {
	reject := errors.New("TEE_CPU_POLICY_REJECTED")
	floor, known := snpFloors[cpu]
	if !known {
		return nil, reject
	}
	raw, err := json.Marshal(artifact)
	if err != nil {
		return nil, err
	}
	copy, err := policy.Parse(raw)
	if err != nil {
		return nil, err
	}
	name, selected, err := copy.PolicyFor(identity, policy.PlatformSEVSNP)
	if err != nil {
		return nil, err
	}
	snp := selected.SEVSNP
	if !productionPolicy(name) && !(router && routerDevelopmentPolicy(copy, name, floor.family)) {
		return nil, reject
	}
	if snp == nil || snp.GuestPolicy.Debug || snp.GuestPolicy.MigrateMA || snp.PermitProvisionalFirmware || snp.VMPL == nil || *snp.VMPL != 0 ||
		snp.MinimumBuild == nil || (snp.MinimumTCB.FmcSpl != nil) != (floor.tcb.FmcSpl != nil) || (snp.MinimumLaunchTCB.FmcSpl != nil) != (floor.tcb.FmcSpl != nil) {
		return nil, reject
	}
	version, ok := versionParts(snp.MinimumAPIVersion)
	if !ok {
		return nil, reject
	}
	if !floors {
		return copy, nil
	}
	if version[0] < floor.api[0] || (version[0] == floor.api[0] && version[1] < floor.api[1]) {
		snp.MinimumAPIVersion = fmt.Sprintf("%d.%d", floor.api[0], floor.api[1])
	}
	*snp.MinimumBuild = max(*snp.MinimumBuild, uint8(floor.build))
	raiseTCB(&snp.MinimumTCB, floor.tcb)
	raiseTCB(&snp.MinimumLaunchTCB, floor.tcb)
	copy.Policies[name] = *selected
	return copy, nil
}
