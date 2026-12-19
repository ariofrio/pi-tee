package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
	"github.com/tinfoilsh/tinfoil-go/verify/internal/endorsement"
	"github.com/tinfoilsh/tinfoil-go/verify/internal/policy"
	"github.com/tinfoilsh/tinfoil-go/verify/internal/quote"
)

const (
	maxAge = 7 * 24 * time.Hour
	skew   = 5 * time.Minute
)

var (
	badEnvelope = errors.New("TEE_ENVELOPE_REJECTED")
	badCPU      = errors.New("TEE_CPU_POLICY_REJECTED")
	badReceipt  = errors.New("TEE_CONFIG_FRESHNESS_REJECTED")
)

type witness struct {
	Tag          string      `json:"tag"`
	Digest       string      `json:"digest"`
	Attestations []byte      `json:"attestations"`
	Source       sourceProof `json:"source"`
	Blob         []byte      `json:"blob"`
}
type input struct {
	Model         string         `json:"model"`
	Nonce         string         `json:"nonce"`
	Envelope      jsontext.Value `json:"envelope"`
	AllowOutdated bool           `json:"allowOutdated"`
	Witness       witness        `json:"witness"`
	Guest         sourceProof    `json:"guest"`
	Engine        sourceProof    `json:"engine"`
	Manifest      []byte         `json:"manifest"`
	Config        []byte         `json:"config"`
	Kernel        []byte         `json:"kernel"`
	Image         []byte         `json:"image"`
}

type result struct {
	Platform       string    `json:"platform"`
	MachinePolicy  string    `json:"machinePolicy"`
	HostLevel      int       `json:"hostLevel"`
	GPUs           int       `json:"gpus"`
	Model          string    `json:"model"`
	GuestTag       string    `json:"guestTag"`
	GuestCommit    string    `json:"guestCommit"`
	SourceCommit   string    `json:"sourceCommit"`
	EngineCommit   string    `json:"engineCommit"`
	ManifestDigest string    `json:"manifestDigest"`
	ConfigDigest   string    `json:"configDigest"`
	PlatformDigest string    `json:"platformDigest"`
	ImageDigest    string    `json:"imageDigest"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

func fresh(now, at time.Time) bool {
	return !at.IsZero() && !at.Before(now.Add(-maxAge)) && !at.After(now.Add(skew))
}

// The public registry can veto an independently eligible configuration.
// ConfigAuthorizer does not check this receipt; require the certified path,
// both TSA timestamps and Rekor v2, with the same exact bytes and identity.
func receipt(c collateral.ConfigEndorsement, model string, now time.Time) (time.Time, error) {
	client, err := endorsement.NewClientFromJSON(roots)
	if err != nil {
		return time.Time{}, badReceipt
	}
	keys, err := endorsement.PublicSigningKeys()
	if err != nil {
		return time.Time{}, badReceipt
	}
	v, err := client.RegistryVerifier(keys)
	if err != nil {
		return time.Time{}, badReceipt
	}
	r, err := v.VerifyCertified(c.Config, c.Bundle, c.Issuer, endorsement.ConfigPolicy{
		Identity: "/tinfoil-inference/" + model, Digest: digestOf(c.Config), RegistryIDs: []string{verify.PublicRegistryID},
		Now: now, MaxAge: maxAge, FutureSkew: skew,
	})
	if err != nil || c.Reference != r.Reference || r.Runtime == nil || !fresh(now, r.SignatureTime) || !fresh(now, r.ApprovalTime) {
		return time.Time{}, badReceipt
	}
	return earlier(r.ApprovalTime, r.SignatureTime).Add(maxAge), nil
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func checkSections(raw []byte, d *document.Document, sel selection, nonce string) error {
	var e struct {
		Format  string             `json:"collateral_format"`
		Entries []collateral.Entry `json:"collateral"`
	}
	if json.Unmarshal(raw, &e) != nil || e.Format != "https://tinfoil.sh/predicate/attestation-collaterals/v3" {
		return badEnvelope
	}
	required := map[string]string{
		"cpu-endorsement": collateral.IntelPCSV1Format, "runtime": collateral.RuntimeV1Format,
		"tinfoil-config": collateral.ConfigEndorsementV2Format, "platform": collateral.SigstorePlatformV1Format,
		"runtime-freshness": collateral.ArtifactFreshnessV1Format, "platform-freshness": collateral.ArtifactFreshnessV1Format,
		"container:sha256:" + sel.Image: collateral.ContainerProvenanceV1Format,
	}
	if d.CPUEvidence().Format == document.SEVSNPReportV1Format {
		required["cpu-endorsement"] = collateral.AMDVCEKV1Format
		required["cpu-crl"] = collateral.AMDCRLV1Format
	}
	for _, entry := range e.Entries {
		if format, ok := required[entry.ID]; !ok || entry.Format != format {
			return badEnvelope
		}
		if entry.ID == "cpu-endorsement" || entry.ID == "cpu-crl" {
			if entry.Role != "endorsement" || !slices.Equal(entry.Subjects, []string{"cpu"}) {
				return badEnvelope
			}
		} else if entry.Role != "reference-values" || entry.Subjects != nil {
			return badEnvelope
		}
		delete(required, entry.ID)
	}
	keys := map[string]string{"tls": "spki-fp-sha256", "hpke": "x25519-hpke", "hpke-pq": "mlkem768-x25519-hpke"}
	for _, k := range d.CryptoMaterialItems() {
		if format, ok := keys[k.ID]; !ok || k.Format != "https://tinfoil.sh/key/"+format+"/v1" {
			return badEnvelope
		}
		delete(keys, k.ID)
	}
	devices := d.DeviceEvidenceItems()
	if len(required) != 0 || len(keys) != 0 || len(devices) != sel.GPUs {
		return badEnvelope
	}
	for i, item := range devices {
		var evidence struct {
			Nonce string `json:"nonce"`
		}
		if item.ID != fmt.Sprintf("gpu%d", i) || item.Kind != "gpu" || item.Vendor != "nvidia" || item.Format != document.NvidiaGPUEvidenceV1Format ||
			json.Unmarshal(item.Evidence, &evidence) != nil || evidence.Nonce != nonce {
			return badEnvelope
		}
	}
	return nil
}

type inspection struct {
	Variant        string `json:"variant"`
	Platform       string `json:"platform"`
	GuestTag       string `json:"guestTag"`
	GuestCommit    string `json:"guestCommit"`
	EngineCommit   string `json:"engineCommit"`
	ImageDigest    string `json:"imageDigest"`
	ConfigDigest   string `json:"configDigest"`
	KernelDigest   string `json:"kernelDigest"`
	IGVMDigest     string `json:"igvmDigest"`
	c              collateral.ConfigEndorsement
	sel            selection
	m              manifest
	host           int
	machinePolicy  string
	platformCommit string
	platformDigest string
}

// Inspection yields bounded lookup hints, not an admission. Verify the
// nonce, section and config bindings before any external artifact lookups.
func (in *input) inspect(now time.Time) (*inspection, error) {
	if len(in.Envelope) > 2<<20 || !sha.MatchString(in.Nonce) || !modelID.MatchString(in.Model) {
		return nil, badEnvelope
	}
	nonce, _ := hex.DecodeString(in.Nonce)
	doc, err := document.Parse(in.Envelope, nonce)
	if err != nil {
		return nil, badEnvelope
	}
	c, err := doc.ConfigEndorsement()
	if err != nil {
		return nil, invalidConfig
	}
	sel, err := appraiseConfig(c.Config, in.Model)
	if err != nil {
		return nil, err
	}
	if err = checkSections(in.Envelope, doc, sel, in.Nonce); err != nil {
		return nil, err
	}

	engineBundle, err := doc.ContainerProvenance(sel.Image)
	if err != nil {
		return nil, badRelease
	}
	engine, err := inferenceBuild.authenticate(engineBundle, sel.Ref, map[string]string{imageName: sel.Image})
	if err != nil || engine.commit != sel.Commit {
		return nil, badRelease
	}
	guest, err := doc.Runtime()
	if err != nil {
		return nil, badLaunch
	}
	m, guestCommit, err := guestRelease(guest)
	if err != nil || guest.Digest == "" {
		return nil, badLaunch
	}
	plat, err := doc.ConfigPlatform()
	if err != nil || plat.Repo != cvmRepo {
		return nil, badRelease
	}
	platform, err := platformBuild.authenticate(plat.Bundle, "refs/tags/"+plat.Tag, map[string]string{"platform-endorsements.json": plat.Digest})
	if err != nil {
		return nil, badRelease
	}
	artifact, err := policy.Parse(platform.predicate)
	if err != nil {
		return nil, badCPU
	}
	cpu, err := quote.Authenticate(doc.CPUEvidence(), doc.CPUEndorsements(), now, nil)
	if err != nil {
		return nil, badCPU
	}
	host, err := localFloors(doc, cpu, artifact, m, c.Config, in.AllowOutdated)
	if err != nil {
		return nil, err
	}

	imageDigest := m.IGVM.SNP
	if cpu.Platform() == policy.PlatformTDX {
		imageDigest = m.IGVM.TDX
	}
	return &inspection{
		Variant: sel.Variant, Platform: cpu.Platform(), GuestTag: guest.Tag, GuestCommit: guestCommit, EngineCommit: engine.commit,
		ImageDigest: sel.Image, ConfigDigest: digestOf(c.Config), KernelDigest: m.Kernel, IGVMDigest: imageDigest,
		c: c, sel: sel, m: m, host: host, machinePolicy: artifact.Machines[cpu.Identity()], platformCommit: platform.commit, platformDigest: plat.Digest,
	}, nil
}

// The signed workflow ref is the core release, not the artifact
// variant. Bind both names instead of accepting arbitrary build metadata.
func gpuVariant(ref, subject, version string) bool {
	return refPattern.MatchString("refs/tags/"+ref) && version == ref+"+gpu" && subject == "tinfoil-inference-"+version+"-manifest.json"
}

func (in *input) appraise(now time.Time) (*result, error) {
	hints, err := in.inspect(now)
	if err != nil {
		return nil, err
	}
	c, sel, m := hints.c, hints.sel, hints.m
	nonce, _ := hex.DecodeString(in.Nonce)
	// Authenticate the entire file through a release tree. This release may
	// be newer than the engine it names and confers no trust in that engine.
	w := in.Witness
	var records struct {
		Entries []struct {
			Bundle jsontext.Value `json:"bundle"`
		} `json:"attestations"`
	}
	if len(w.Attestations) > 2<<20 || json.Unmarshal(w.Attestations, &records) != nil || len(records.Entries) != 1 {
		return nil, badRelease
	}
	proof, err := inferenceBuild.authenticate(records.Entries[0].Bundle, "refs/tags/"+w.Tag, map[string]string{imageName: w.Digest})
	if err != nil {
		return nil, err
	}
	if err = w.Source.config(proof.commit, in.Model, sel.Variant, w.Blob, c.Config); err != nil {
		return nil, err
	}
	expiry, err := receipt(c, in.Model, now)
	if err != nil {
		return nil, err
	}
	authorizer := verify.ConfigAuthorizer{Authorize: func(candidate collateral.ConfigEndorsement) error {
		if !bytes.Equal(candidate.Config, c.Config) {
			return invalidConfig
		}
		return nil
	}}
	verifier, err := verify.NewVerifier(authorizer, verify.Policy{FreshnessMaxAge: maxAge})
	if err != nil {
		return nil, badEnvelope
	}
	report, err := verifier.VerifyV3At(in.Envelope, nonce, verify.Pin{}, now)
	if err != nil || report.VerifiedFacts == nil {
		return nil, badEnvelope
	}
	facts := report.VerifiedFacts
	cfg, ok := facts.Config()
	if !ok || cfg.Source != verify.SourcePolicy || cfg.Digest != digestOf(c.Config) {
		return nil, invalidConfig
	}
	rt, ok := facts.Runtime()
	pl, hasPlatform := facts.Platform()
	if !ok || !hasPlatform || rt.Source != verify.SourceEndorsement || pl.Source != verify.SourceEndorsement ||
		pl.Commit != hints.platformCommit || pl.Digest != hints.platformDigest || rt.Commit != hints.GuestCommit || !gpuVariant(rt.Tag, rt.Name, hints.GuestTag) ||
		!fresh(now, rt.ApprovalTime) || !fresh(now, pl.ApprovalTime) {
		return nil, badReceipt
	}
	expiry = earlier(expiry, facts.FreshnessExpiresAt())
	if !expiry.After(now) {
		return nil, badReceipt
	}

	if err = in.Engine.engine(sel.Commit); err != nil {
		return nil, err
	}
	if err = checkImage(sel.Image, in.Manifest, in.Config); err != nil {
		return nil, err
	}
	if err = in.Guest.guest(hints.GuestCommit); err != nil {
		return nil, err
	}
	if err = m.verifyLaunch(hints.Platform == policy.PlatformTDX, in.Image, in.Kernel); err != nil {
		return nil, err
	}
	return &result{
		Platform: hints.Platform, MachinePolicy: hints.machinePolicy, HostLevel: hints.host,
		GPUs: sel.GPUs, Model: in.Model, GuestTag: hints.GuestTag, GuestCommit: hints.GuestCommit, SourceCommit: proof.commit, EngineCommit: sel.Commit,
		ManifestDigest: rt.Digest, ConfigDigest: cfg.Digest, PlatformDigest: pl.Digest, ImageDigest: sel.Image, ExpiresAt: expiry,
	}, nil
}

// Reassemble the same authenticated quote with the componentwise maximum
// of local and publisher floors, preserving the original config binding.
func localFloors(doc *document.Document, cpu *quote.Authenticated, artifact *policy.Artifact, m manifest, config []byte, allowOutdated bool) (int, error) {
	valid := func(a *policy.Artifact) bool {
		refs := quote.ConfigReferenceValues{Endorsements: a, Runtime: &m.IGVM.Measurements, Hash: sha256.Sum256(config)}
		assembled, err := quote.Assemble(doc, refs, nil, cpu)
		return err == nil && assembled.Validate() == nil
	}
	if cpu.Platform() == policy.PlatformTDX {
		a, err := floorTDXArtifact(artifact, cpu.Identity())
		if err == nil && valid(a) {
			return 1, nil
		}
	} else if cpu.Platform() == policy.PlatformSEVSNP {
		cpuid, err := snpCPU(doc.CPUEvidence().Report)
		if err != nil {
			return 0, badCPU
		}
		a, err := snpArtifactPolicy(artifact, cpu.Identity(), cpuid, true)
		if err != nil {
			return 0, badCPU
		}
		if valid(a) {
			return 1, nil
		}
		if allowOutdated {
			base, err := snpArtifactPolicy(artifact, cpu.Identity(), cpuid, false)
			if err == nil && valid(base) {
				return 2, nil
			}
		}
	}
	return 0, badCPU
}
