package main

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/tinfoilsh/go-sev-guest/abi"
	"github.com/tinfoilsh/go-sev-guest/kds"
	"github.com/tinfoilsh/go-sev-guest/proto/sevsnp"
	"github.com/tinfoilsh/go-sev-guest/validate"
	"github.com/tinfoilsh/go-sev-guest/verify"
	"github.com/tinfoilsh/go-sev-guest/verify/trust"
)

// AMD KDS /vcek/v1/Turin/cert_chain: ASK then ARK. A repo-owned copy, so the
// anchor changes only when this file is deliberately replaced.
//
//go:embed turin_cert_chain.pem
var turinCertChain []byte

// Only CPUs with a local floor are admitted; their KDS product line selects
// the pinned chain and VCEK layout.
var turinCPUID = [3]byte{0x1a, 0x02, 0x01}

// The hard minimum below which no rating is offered: the AMD-SB-3019/3020/3027
// fixes that pi-tee required before AMD-SB-3059/3061 (docs/reference/hardware-policy.md).
// Higher local floors decide H1 in TypeScript from the authenticated values returned.
var turinHardMinimum = kds.TCBParts{FmcSpl: 1, BlSpl: 1, TeeSpl: 1, SnpSpl: 0x04, UcodeSpl: 0x51}

const (
	turinMinimumAPI   = 1<<8 | 58
	turinMinimumBuild = 0
)

type input struct {
	Report   string `json:"report"`
	VCEK     string `json:"vcek"`
	CRL      string `json:"crl"`
	HostData string `json:"hostData"`
}

type result struct {
	CPU          string    `json:"cpu"`
	ChipID       string    `json:"chipId"`
	ReportData   string    `json:"reportData"`
	HostData     string    `json:"hostData"`
	Measurement  string    `json:"measurement"`
	Version      uint32    `json:"version"`
	Policy       string    `json:"policy"`
	PlatformInfo string    `json:"platformInfo"`
	Build        uint32    `json:"build"`
	API          [2]uint32 `json:"api"`
	// TCB components in pi-tee's order: bootloader, TEE, SNP, microcode, FMC.
	Current   [5]uint8 `json:"current"`
	Launch    [5]uint8 `json:"launch"`
	Reported  [5]uint8 `json:"reported"`
	Committed [5]uint8 `json:"committed"`
}

// pinnedRoots builds a fresh root set per appraisal: the library caches the
// CRL it checked on this object, and supplied collateral must not leak into
// another appraisal.
func pinnedRoots() (*trust.AMDRootCerts, error) {
	roots := new(trust.AMDRootCerts)
	if err := roots.FromKDSCertBytes(turinCertChain); err != nil {
		return nil, err
	}
	roots.ProductLine = "Turin"
	return roots, nil
}

// offlineGetter answers the library's CRL fetch from the supplied CRL; any other
// fetch fails, so the module never needs, or gets, the network.
type offlineGetter struct{ crl []byte }

func (g offlineGetter) Get(target string) ([]byte, error) {
	u, err := url.Parse(target)
	if err == nil && u.Scheme == "https" && u.Host == "kdsintf.amd.com" && u.Path == "/vcek/v1/Turin/crl" {
		return g.crl, nil
	}
	return nil, fmt.Errorf("offline appraisal cannot fetch %s", target)
}

func decode64(value string, name string) ([]byte, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) == 0 || base64.StdEncoding.EncodeToString(raw) != value {
		return nil, fmt.Errorf("invalid %s", name)
	}
	return raw, nil
}

func tcb(value uint64) [5]uint8 {
	return [5]uint8{uint8(value >> 8), uint8(value >> 16), uint8(value >> 24), uint8(value >> 56), uint8(value)}
}

// authenticateCRL authenticates a rollback-floor input, not an endorsement
// of the ASK. In particular an authentic revocation must pass this check.
func authenticateCRL(der []byte, roots func() (*trust.AMDRootCerts, error), now time.Time) error {
	crl, err := x509.ParseRevocationList(der)
	if err != nil || !bytes.Equal(crl.Raw, der) || crl.Number == nil || crl.Number.Sign() < 0 ||
		now.Before(crl.ThisUpdate) || !now.Before(crl.NextUpdate) {
		return errors.New("invalid or stale CRL")
	}
	root, err := roots()
	if err != nil {
		return err
	}
	ark := root.ProductCerts.Ark
	if !bytes.Equal(crl.RawIssuer, ark.RawSubject) {
		return errors.New("unexpected CRL issuer")
	}
	return crl.CheckSignatureFrom(ark)
}

// appraise authenticates one raw SEV-SNP report to the pinned AMD root with a
// supplied VCEK and CRL, then applies the hard minimum and production rules.
// It returns only authenticated fields.
func appraise(in input, roots func() (*trust.AMDRootCerts, error), now time.Time) (*result, error) {
	report, err := decode64(in.Report, "report")
	if err != nil {
		return nil, err
	}
	if len(report) != abi.ReportSize {
		return nil, fmt.Errorf("report must be %d bytes", abi.ReportSize)
	}
	vcek, err := decode64(in.VCEK, "vcek")
	if err != nil {
		return nil, err
	}
	crlDER, err := decode64(in.CRL, "crl")
	if err != nil {
		return nil, err
	}
	hostData, err := hex.DecodeString(in.HostData)
	if err != nil || len(hostData) != 32 || hex.EncodeToString(hostData) != in.HostData {
		return nil, errors.New("invalid hostData")
	}
	parsed, err := abi.ReportToProto(report)
	if err != nil {
		return nil, fmt.Errorf("parsing report: %w", err)
	}
	if parsed.GetVersion() < abi.ReportVersion3 {
		return nil, errors.New("report carries no CPUID")
	}
	family, model, stepping := abi.FmsFromCpuid1Eax(parsed.GetCpuid1EaxFms())
	if [3]byte{family, model, stepping} != turinCPUID {
		return nil, fmt.Errorf("unsupported CPUID %02x/%02x/%02x", family, model, stepping)
	}
	signer, err := abi.ParseSignerInfo(parsed.GetSignerInfo())
	if err != nil {
		return nil, err
	}
	if signer.SigningKey != abi.VcekReportSigner || signer.MaskChipKey {
		return nil, errors.New("report must be signed by an unmasked VCEK")
	}
	// go-sev-guest skips the VCEK HWID comparison for an all-zero CHIP_ID, and
	// compares only the first eight bytes on Turin. Require exactly that shape.
	chip := parsed.GetChipId()
	if len(chip) != abi.ChipIDSize || bytes.Equal(chip[:8], make([]byte, 8)) || !bytes.Equal(chip[8:], make([]byte, abi.ChipIDSize-8)) {
		return nil, errors.New("Turin CHIP_ID must be a nonzero eight-byte ID followed by zero padding")
	}
	// The library verifies the CRL's signature and revocations, not its validity window.
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		return nil, fmt.Errorf("parsing CRL: %w", err)
	}
	if now.Before(crl.ThisUpdate) || now.After(crl.NextUpdate) {
		return nil, errors.New("CRL is outside its validity window")
	}
	root, err := roots()
	if err != nil {
		return nil, err
	}
	product := abi.SevProductFromCpuid1Eax(parsed.GetCpuid1EaxFms())
	attestation := &sevsnp.Attestation{
		Report: parsed,
		CertificateChain: &sevsnp.CertificateChain{
			VcekCert: vcek, AskCert: root.ProductCerts.Ask.Raw, ArkCert: root.ProductCerts.Ark.Raw,
		},
		Product: product,
	}
	if err := verify.SnpAttestation(attestation, &verify.Options{
		CheckRevocations: true, DisableCertFetching: true, Getter: offlineGetter{crlDER}, Now: now,
		TrustedRoots: map[string][]*trust.AMDRootCerts{"Turin": {root}}, Product: product,
	}); err != nil {
		return nil, fmt.Errorf("authenticating report: %w", err)
	}
	minimum, err := kds.NewTCBParts("Turin", turinHardMinimum)
	if err != nil {
		return nil, err
	}
	vmpl := 0
	// GuestPolicy is a maximum: debug and migration agents are refused, other
	// guest-chosen restrictions are allowed.
	if err := validate.SnpAttestation(attestation, &validate.Options{
		GuestPolicy:               abi.SnpPolicy{SMT: true, CXLAllowed: true},
		HostData:                  hostData,
		MinimumBuild:              turinMinimumBuild,
		MinimumVersion:            turinMinimumAPI,
		MinimumTCB:                minimum,
		MinimumLaunchTCB:          minimum,
		PermitProvisionalFirmware: false,
		VMPL:                      &vmpl,
	}); err != nil {
		return nil, fmt.Errorf("validating report: %w", err)
	}
	if !bytes.Equal(parsed.GetHostData(), hostData) {
		return nil, errors.New("HOST_DATA mismatch")
	}
	return &result{
		CPU:          fmt.Sprintf("%02x/%02x/%02x", family, model, stepping),
		ChipID:       hex.EncodeToString(parsed.GetChipId()[:8]),
		ReportData:   hex.EncodeToString(parsed.GetReportData()),
		HostData:     hex.EncodeToString(parsed.GetHostData()),
		Measurement:  hex.EncodeToString(parsed.GetMeasurement()),
		Version:      parsed.GetVersion(),
		Policy:       fmt.Sprintf("0x%x", parsed.GetPolicy()),
		PlatformInfo: fmt.Sprintf("0x%x", parsed.GetPlatformInfo()),
		Build:        parsed.GetCurrentBuild(),
		API:          [2]uint32{parsed.GetCurrentMajor(), parsed.GetCurrentMinor()},
		Current:      tcb(parsed.GetCurrentTcb()),
		Launch:       tcb(parsed.GetLaunchTcb()),
		Reported:     tcb(parsed.GetReportedTcb()),
		Committed:    tcb(parsed.GetCommittedTcb()),
	}, nil
}

func failureCode(err error) string {
	if err != nil && strings.HasPrefix(err.Error(), "TEE_") {
		return err.Error()
	}
	return "TEE_CPU_POLICY_REJECTED"
}
