package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/tinfoilsh/tinfoil-go/verifier/policy"
)

func TestPolicyInspectionAppliesFloorsWithoutAlteringPublisherInput(t *testing.T) {
	for _, minimum := range []struct {
		svn         string
		edition     int
		wantSVN     string
		wantEdition int
	}{
		{strings.Repeat("00", 16), 0, "030102" + strings.Repeat("00", 13), 20},
		{"040203" + strings.Repeat("00", 13), 25, "040203" + strings.Repeat("00", 13), 25},
	} {
		input, _ := json.Marshal(map[string]any{
			"identity": strings.Repeat("a", 32),
			"artifact": map[string]any{
				"format":       "https://tinfoil.sh/predicate/platform-endorsements/v1",
				"machines":     map[string]string{strings.Repeat("a", 32): "tdx-test-prod"},
				"measurements": map[string]any{"test": map[string]any{"mrtd": strings.Repeat("0", 96), "rtmr0": strings.Repeat("0", 96), "shape": map[string]any{"cpus": 16, "memory_mb": 65536, "gpus": 1, "disks": 5}}},
				"policies": map[string]any{"tdx-test-prod": map[string]any{"platform": "tdx", "tdx": map[string]any{
					"qe_vendor_id": "939a7233f79c4ca9940a0db3957f0607", "minimum_tee_tcb_svn": minimum.svn,
					"mr_seam": strings.Repeat("0", 96), "td_attributes": "0000001000000000", "xfam": strings.Repeat("0", 16),
					"minimum_tcb_evaluation_data_number": minimum.edition, "platform_measurements": []string{"test"},
				}}},
			},
		})
		var out bytes.Buffer
		if runPolicyInspection(bytes.NewReader(input), &out) != 0 {
			t.Fatalf("policy inspection: %s", out.String())
		}
		var result map[string]any
		if json.Unmarshal(out.Bytes(), &result) != nil || result["minimumTEETCBSVN"] != minimum.wantSVN || result["minimumTCBEvaluationDataNumber"] != float64(minimum.wantEdition) || result["publisherInputUnchanged"] != true || result["policyAuthenticated"] != false || result["inferenceQualified"] != false {
			t.Fatalf("incorrect local floor application/scope: %s", out.String())
		}
	}
}

func TestTDXFloorsRejectNonProductionPolicies(t *testing.T) {
	input, _ := json.Marshal(map[string]any{
		"identity": strings.Repeat("a", 32),
		"artifact": map[string]any{
			"format":       "https://tinfoil.sh/predicate/platform-endorsements/v1",
			"machines":     map[string]string{strings.Repeat("a", 32): "tdx-test-dev"},
			"measurements": map[string]any{"test": map[string]any{"mrtd": strings.Repeat("0", 96), "rtmr0": strings.Repeat("0", 96), "shape": map[string]any{"cpus": 16, "memory_mb": 65536, "gpus": 1, "disks": 5}}},
			"policies": map[string]any{"tdx-test-dev": map[string]any{"platform": "tdx", "tdx": map[string]any{
				"qe_vendor_id": "939a7233f79c4ca9940a0db3957f0607", "minimum_tee_tcb_svn": strings.Repeat("00", 16),
				"mr_seam": strings.Repeat("0", 96), "td_attributes": "0000001000000000", "xfam": strings.Repeat("0", 16),
				"minimum_tcb_evaluation_data_number": 0, "platform_measurements": []string{"test"},
			}}},
		},
	})
	var out bytes.Buffer
	if runPolicyInspection(bytes.NewReader(input), &out) == 0 {
		t.Fatalf("development policy accepted: %s", out.String())
	}
}

func snpArtifact(t *testing.T, name string, turin bool, weak bool) (*policy.Artifact, string) {
	t.Helper()
	tcb := map[string]any{"bl_spl": 7, "tee_spl": 0, "snp_spl": 14, "ucode_spl": 72}
	api, build := "1.55", 21
	info := map[string]any{"smt_enabled": true, "tsme_enabled": true, "ecc_enabled": true, "alias_check_complete": true}
	if turin {
		tcb = map[string]any{"fmc_spl": 1, "bl_spl": 1, "tee_spl": 1, "snp_spl": 4, "ucode_spl": 82}
		api, build = "1.58", 0
		info["iommu_write_safe"] = true
	}
	if weak {
		for key := range tcb {
			tcb[key] = 0
		}
		api, build = "0.0", 0
	}
	identity := strings.Repeat("b", 128)
	raw, _ := json.Marshal(map[string]any{
		"format":   "https://tinfoil.sh/predicate/platform-endorsements/v1",
		"machines": map[string]string{identity: name},
		"policies": map[string]any{name: map[string]any{"platform": "sev-snp", "sev_snp": map[string]any{
			"minimum_build": build, "minimum_api_version": api, "minimum_abi_version": "0.0", "minimum_guest_svn": 0,
			"minimum_tcb": tcb, "minimum_launch_tcb": tcb,
			"guest_policy":  map[string]any{"debug": false, "smt": true, "migrate_ma": false, "single_socket": false},
			"platform_info": info, "permit_provisional_firmware": false, "vmpl": 0,
			"host_data": strings.Repeat("0", 64), "image_id": strings.Repeat("0", 32), "family_id": strings.Repeat("0", 32),
			"minimum_launch_mitigation_vector": 0, "minimum_current_mitigation_vector": 0,
		}}},
	})
	artifact, err := policy.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return artifact, identity
}

func snpFloorsOf(t *testing.T, artifact *policy.Artifact, identity string) (snp, ucode uint8, api string) {
	t.Helper()
	_, selected, err := artifact.PolicyFor(identity, policy.PlatformSEVSNP)
	if err != nil {
		t.Fatal(err)
	}
	p := selected.SEVSNP
	if *p.MinimumTCB.SnpSpl != *p.MinimumLaunchTCB.SnpSpl || *p.MinimumTCB.UcodeSpl != *p.MinimumLaunchTCB.UcodeSpl {
		t.Fatalf("launch and current floors differ: %+v", p)
	}
	return *p.MinimumTCB.SnpSpl, *p.MinimumTCB.UcodeSpl, p.MinimumAPIVersion
}

func snpBuildOf(t *testing.T, artifact *policy.Artifact, identity string) uint8 {
	t.Helper()
	_, selected, err := artifact.PolicyFor(identity, policy.PlatformSEVSNP)
	if err != nil {
		t.Fatal(err)
	}
	return *selected.SEVSNP.MinimumBuild
}

// AMD has no UpToDate verdict: per-CPU floors from AMD's bulletins
// (through AMD-SB-3059 and AMD-SB-3061) backstop the publisher's, keyed on
// the report's authenticated CPUID. Build/API are the bulletin's SEV firmware
// version (API 1.58 restarted the build counter).
func TestSNPLocalFloorsFollowAMDBulletinsPerCPU(t *testing.T) {
	for _, item := range []struct {
		name               string
		cpu                [3]byte
		turin              bool
		wantSNP, wantUcode uint8
		wantAPI            string
		wantBuild          uint8
	}{
		{"Genoa B1", [3]byte{0x19, 0x11, 0x01}, false, 0x1e, 0x5b, "1.58", 4},
		{"Genoa-X B2", [3]byte{0x19, 0x11, 0x02}, false, 0x1e, 0x5b, "1.58", 4},
		{"Turin C1", [3]byte{0x1a, 0x02, 0x01}, true, 0x08, 0x76, "1.58", 10},
	} {
		weak, identity := snpArtifact(t, "amd-test-prod", item.turin, true)
		floored, err := floorSNPArtifact(weak, identity, item.cpu, false)
		if err != nil {
			t.Fatalf("%s: %v", item.name, err)
		}
		if snp, ucode, api := snpFloorsOf(t, floored, identity); snp != item.wantSNP || ucode != item.wantUcode || api != item.wantAPI {
			t.Fatalf("%s: floors snp=%#x ucode=%#x api=%s", item.name, snp, ucode, api)
		}
		if build := snpBuildOf(t, floored, identity); build != item.wantBuild {
			t.Fatalf("%s: build floor %d", item.name, build)
		}
		if snp, _, _ := snpFloorsOf(t, weak, identity); snp != 0 {
			t.Fatalf("%s: publisher input was altered", item.name)
		}
		// Stronger publisher floors are preserved.
		strong, _ := snpArtifact(t, "amd-test-prod", item.turin, false)
		name, selected, _ := strong.PolicyFor(identity, policy.PlatformSEVSNP)
		*selected.SEVSNP.MinimumTCB.UcodeSpl, *selected.SEVSNP.MinimumLaunchTCB.UcodeSpl = 250, 250
		selected.SEVSNP.MinimumAPIVersion = "9.12"
		strong.Policies[name] = *selected
		floored, err = floorSNPArtifact(strong, identity, item.cpu, false)
		if _, ucode, api := snpFloorsOf(t, floored, identity); err != nil || ucode != 250 || api != "9.12" {
			t.Fatalf("%s: stronger floors not preserved: %v", item.name, err)
		}
	}
}

func TestSNPFloorsRejectUnknownCPUsMismatchedShapesAndNonProductionPolicies(t *testing.T) {
	genoa, turin := [3]byte{0x19, 0x11, 0x01}, [3]byte{0x1a, 0x02, 0x01}
	for _, item := range []struct {
		name   string
		policy string
		turin  bool
		cpu    [3]byte
	}{
		{"Milan", "amd-test-prod", false, [3]byte{0x19, 0x01, 0x01}},
		{"Turin Dense", "amd-test-prod", true, [3]byte{0x1a, 0x11, 0x00}},
		{"Genoa stepping 0", "amd-test-prod", false, [3]byte{0x19, 0x11, 0x00}},
		{"Genoa CPU, Turin policy", "amd-test-prod", true, genoa},
		{"Turin CPU, Genoa policy", "amd-test-prod", false, turin},
		{"development policy", "amd-genoa-dev", false, genoa},
	} {
		artifact, identity := snpArtifact(t, item.policy, item.turin, false)
		if _, err := floorSNPArtifact(artifact, identity, item.cpu, false); err == nil {
			t.Fatalf("%s: accepted", item.name)
		}
	}
}

func TestOutdatedSNPAdmissionKeepsAuthenticatedPublisherFloorsAndProductionRules(t *testing.T) {
	artifact, identity := snpArtifact(t, "snp-test-prod", false, false)
	cpu := [3]byte{0x19, 0x11, 0x01}
	outdated, err := baseSNPArtifact(artifact, identity, cpu, false)
	if err != nil {
		t.Fatal(err)
	}
	if snp, ucode, _ := snpFloorsOf(t, outdated, identity); snp != 14 || ucode != 72 {
		t.Fatalf("publisher minima changed: %d/%d", snp, ucode)
	}
	if _, err := baseSNPArtifact(artifact, identity, [3]byte{}, false); err == nil {
		t.Fatal("unknown CPU accepted")
	}
	for _, name := range []string{"snp-test-dev", "snp-test-prod"} {
		bad, id := snpArtifact(t, name, false, false)
		if name == "snp-test-prod" {
			key, selected, _ := bad.PolicyFor(id, policy.PlatformSEVSNP)
			selected.SEVSNP.GuestPolicy.Debug = true
			bad.Policies[key] = *selected
		}
		if _, err := baseSNPArtifact(bad, id, cpu, false); err == nil {
			t.Fatal("non-production or debug policy accepted")
		}
	}
}

// Both policies are parsed and compared before local floors can mask a
// weaker publisher minimum. The selected policy, not its sibling, must
// still govern quote validation, even on the H2 path.
func TestRouterDevelopmentPolicy(t *testing.T) {
	for _, tc := range []struct {
		family string
		turin  bool
		cpu    [3]byte
	}{
		{"amd-genoa", false, [3]byte{0x19, 0x11, 0x01}},
		{"amd-genoa", false, [3]byte{0x19, 0x11, 0x02}},
		{"amd-turin", true, [3]byte{0x1a, 0x02, 0x01}},
	} {
		devName, prodName := tc.family+"-dev", tc.family+"-prod"
		for _, test := range []struct {
			name   string
			accept bool
			change func(dev, prod *policy.SEVSNPPolicy)
		}{
			{"equal", true, func(d, p *policy.SEVSNPPolicy) { d.PlatformInfo.SMTEnabled = true }},
			{"SMT disabled", true, func(d, p *policy.SEVSNPPolicy) {}},
			{"higher minima", true, func(d, p *policy.SEVSNPPolicy) {
				*d.MinimumBuild, d.MinimumAPIVersion, d.MinimumABIVersion, *d.MinimumGuestSVN = 30, "1.59", "1.51", 2
				*d.MinimumTCB.SnpSpl, *d.MinimumLaunchTCB.UcodeSpl = 0x20, 0x80
				*d.MinimumLaunchMitigationVector, *d.MinimumCurrentMitigationVector = 3, 5
			}},
			{"SMT re-enabled", false, func(d, p *policy.SEVSNPPolicy) { d.PlatformInfo.SMTEnabled, p.PlatformInfo.SMTEnabled = true, false }},
			{"weaker build", false, func(d, p *policy.SEVSNPPolicy) { *p.MinimumBuild++ }},
			{"weaker API", false, func(d, p *policy.SEVSNPPolicy) { d.MinimumAPIVersion = "1.9" }},
			{"weaker ABI", false, func(d, p *policy.SEVSNPPolicy) { p.MinimumABIVersion = "1.51" }},
			{"weaker guest SVN", false, func(d, p *policy.SEVSNPPolicy) { *p.MinimumGuestSVN++ }},
			{"weaker reported TCB", false, func(d, p *policy.SEVSNPPolicy) { *d.MinimumTCB.SnpSpl--; *d.MinimumTCB.BlSpl++ }},
			{"weaker launch TCB", false, func(d, p *policy.SEVSNPPolicy) { *d.MinimumLaunchTCB.UcodeSpl-- }},
			{"different FMC", false, func(d, p *policy.SEVSNPPolicy) { p.MinimumLaunchTCB.FmcSpl = u8(2) }},
			{"missing mitigation bit", false, func(d, p *policy.SEVSNPPolicy) { *d.MinimumLaunchMitigationVector = 2 }},
			{"missing current mitigation", false, func(d, p *policy.SEVSNPPolicy) { *d.MinimumCurrentMitigationVector = 0 }},
			{"TSME disabled", false, func(d, p *policy.SEVSNPPolicy) { d.PlatformInfo.TSMEEnabled = false }},
			{"ECC disabled", false, func(d, p *policy.SEVSNPPolicy) { d.PlatformInfo.ECCEnabled = false }},
			{"alias check missing", false, func(d, p *policy.SEVSNPPolicy) { d.PlatformInfo.AliasCheckComplete = false }},
			{"guest SMT differs", false, func(d, p *policy.SEVSNPPolicy) { d.GuestPolicy.SMT = false }},
			{"different host data", false, func(d, p *policy.SEVSNPPolicy) { d.HostData = strings.Repeat("1", 64) }},
			{"different image", false, func(d, p *policy.SEVSNPPolicy) { d.ImageID = strings.Repeat("1", 32) }},
			{"different family ID", false, func(d, p *policy.SEVSNPPolicy) { d.FamilyID = strings.Repeat("1", 32) }},
			{"both debug", false, func(d, p *policy.SEVSNPPolicy) { d.GuestPolicy.Debug, p.GuestPolicy.Debug = true, true }},
			{"both provisional", false, func(d, p *policy.SEVSNPPolicy) { d.PermitProvisionalFirmware, p.PermitProvisionalFirmware = true, true }},
		} {
			t.Run(tc.family+"/"+test.name, func(t *testing.T) {
				a, id := snpArtifact(t, devName, tc.turin, false)
				b, _ := snpArtifact(t, prodName, tc.turin, false)
				a.Policies[prodName] = b.Policies[prodName]
				dev, prod := a.Policies[devName].SEVSNP, a.Policies[prodName].SEVSNP
				dev.PlatformInfo.SMTEnabled = false
				for _, s := range []*policy.SEVSNPPolicy{dev, prod} {
					*s.MinimumLaunchMitigationVector, *s.MinimumCurrentMitigationVector = 1, 1
				}
				test.change(dev, prod)
				before, _ := json.Marshal(a)
				for _, apply := range []func(*policy.Artifact, string, [3]byte, bool) (*policy.Artifact, error){floorSNPArtifact, baseSNPArtifact} {
					if _, err := apply(a, id, tc.cpu, false); err == nil {
						t.Fatal("worker admitted dev")
					}
					got, err := apply(a, id, tc.cpu, true)
					if (err == nil) != test.accept {
						t.Fatalf("want router acceptance %v; err=%v", test.accept, err)
					}
					if err == nil && (got.Machines[id] != devName || got.Policies[devName].SEVSNP.PlatformInfo != dev.PlatformInfo) {
						t.Fatal("substituted production policy")
					}
				}
				if test.accept {
					floored, _ := floorSNPArtifact(a, id, tc.cpu, true)
					base, _ := baseSNPArtifact(a, id, tc.cpu, true)
					if *floored.Policies[devName].SEVSNP.MinimumTCB.SnpSpl != max(*dev.MinimumTCB.SnpSpl, *snpFloors[tc.cpu].tcb.SnpSpl) || !reflect.DeepEqual(base.Policies[devName].SEVSNP, dev) {
						t.Fatal("incorrect local or publisher floors")
					}
				}
				if after, _ := json.Marshal(a); !bytes.Equal(before, after) {
					t.Fatal("changed publisher input")
				}
			})
		}
	}
}

func TestRouterRequiresSameFamilyProductionPolicy(t *testing.T) {
	for _, tc := range []struct {
		cpu           [3]byte
		turin         bool
		family, alias string
	}{
		{[3]byte{0x19, 0x11, 1}, false, "amd-genoa", "amd-genoa-alt"},
		{[3]byte{0x19, 0x11, 2}, false, "amd-genoa", "amd-turin"},
		{[3]byte{0x1a, 0x02, 1}, true, "amd-turin", "amd-genoa"},
	} {
		for _, pair := range [][2]string{
			{tc.family + "-dev", ""}, {tc.family + "-dev", tc.alias + "-prod"},
			{tc.family + "-test", tc.family + "-prod"}, {"-dev", "-prod"},
			{tc.alias + "-dev", tc.alias + "-prod"}, {"unrelated-dev", "unrelated-prod"},
		} {
			a, id := snpArtifact(t, pair[0], tc.turin, true)
			if pair[1] != "" {
				a.Policies[pair[1]] = a.Policies[pair[0]]
			}
			// A weaker matching alias pair must not bypass the real CPU family's policy.
			if pair[0] != tc.family+"-dev" {
				prod, _ := snpArtifact(t, tc.family+"-prod", tc.turin, false)
				a.Policies[tc.family+"-prod"] = prod.Policies[tc.family+"-prod"]
			}
			for _, floors := range []bool{true, false} {
				if _, err := snpArtifactPolicy(a, id, tc.cpu, floors, true); err == nil {
					t.Errorf("%s accepted %q with %q (local floors: %v)", tc.family, pair[0], pair[1], floors)
				}
			}
		}
	}
}
