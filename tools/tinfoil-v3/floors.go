package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"github.com/tinfoilsh/tinfoil-go/verify/internal/policy"
	"strconv"
	"strings"
)

// Keep in sync with tinfoil-public-build/release.go. The v3 policy types
// belong to a separate SDK module and have no router development path.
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

// snpCPU reads CPUID family/model/stepping (report version 3+, offsets
// 0x188-0x18A) from the report bytes quote.Authenticate verified.
func snpCPU(report []byte) ([3]byte, error) {
	if len(report) != 0x4a0 || binary.LittleEndian.Uint32(report[0:4]) < 3 {
		return [3]byte{}, errors.New("TEE_CPU_POLICY_REJECTED")
	}
	return [3]byte{report[0x188], report[0x189], report[0x18a]}, nil
}

func snpArtifactPolicy(artifact *policy.Artifact, identity string, cpu [3]byte, floors bool) (*policy.Artifact, error) {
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
	if !productionPolicy(name) || !strings.HasPrefix(name, floor.family+"-") {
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
