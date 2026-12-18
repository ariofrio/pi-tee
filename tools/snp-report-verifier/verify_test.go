package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/go-sev-guest/abi"
	"github.com/tinfoilsh/go-sev-guest/kds"
	sevtest "github.com/tinfoilsh/go-sev-guest/testing"
	"github.com/tinfoilsh/go-sev-guest/verify/trust"
)

// Synthetic evidence only: a test-only AMD chain from go-sev-guest signs
// reports built here. Production roots are pinned and reject it.

var testNow = time.Date(2026, time.December, 18, 0, 0, 0, 0, time.UTC)

// Turin TCB_VERSION: FMC, bootloader, TEE, SNP in bytes 0-3, microcode in byte 7.
func turinTCB(fmc, bl, tee, snp, ucode uint8) uint64 {
	return uint64(fmc) | uint64(bl)<<8 | uint64(tee)<<16 | uint64(snp)<<24 | uint64(ucode)<<56
}

var (
	goodTCB  = turinTCB(1, 3, 3, 8, 0x76)
	testChip = []byte{0xc0, 0xff, 0xee, 0x00, 0x11, 0x22, 0x33, 0x44}
	testHost = sha256.Sum256([]byte("synthetic mr_config"))
)

type fixture struct {
	signer *sevtest.AmdSigner
	report []byte
	crl    []byte
}

func newSigner(t *testing.T, tcb uint64, chip []byte) *sevtest.AmdSigner {
	return newSignerWithKeys(t, tcb, chip, sevtest.DefaultAmdKeys())
}

// otherKeys is an unrelated test-only AMD key set; the default set is fixed.
func otherKeys(t *testing.T) *sevtest.AmdKeys {
	t.Helper()
	rsaKey := func() *rsa.PrivateKey {
		key, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	ecKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	return &sevtest.AmdKeys{Ark: rsaKey(), Ask: rsaKey(), Asvk: rsaKey(), Vcek: ecKey(), Vlek: ecKey()}
}

func newSignerWithKeys(t *testing.T, tcb uint64, chip []byte, keys *sevtest.AmdKeys) *sevtest.AmdSigner {
	t.Helper()
	created := testNow.Add(-24 * time.Hour)
	builder := &sevtest.AmdSignerBuilder{
		Keys: keys, ProductName: "Turin-B1", ArkCreationTime: created, AskCreationTime: created, AsvkCreationTime: created,
		VcekCreationTime: created, VlekCreationTime: created, CSPID: "go-sev-guest", TCB: kds.TCBVersion(tcb),
	}
	copy(builder.HWID[:], chip)
	signer, err := builder.TestOnlyCertChain()
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

type reportFields struct {
	version                uint32
	policy                 uint64
	vmpl                   uint32
	signerInfo             uint32
	current, reported      uint64
	committed, launch      uint64
	build, minor, major    uint8
	cbuild, cminor, cmajor uint8
	cpuid                  [3]byte
	hostData               [32]byte
	chip                   []byte
}

func goodFields() reportFields {
	return reportFields{version: 5, policy: 0x30000, current: goodTCB, reported: goodTCB, committed: goodTCB, launch: goodTCB,
		build: 10, minor: 58, major: 1, cbuild: 10, cminor: 58, cmajor: 1, cpuid: turinCPUID, hostData: testHost, chip: testChip}
}

func buildReport(t *testing.T, signer *sevtest.AmdSigner, f reportFields) []byte {
	t.Helper()
	r := make([]byte, abi.ReportSize)
	le32, le64 := binary.LittleEndian.PutUint32, binary.LittleEndian.PutUint64
	le32(r[0x00:], f.version)
	le64(r[0x08:], f.policy)
	le32(r[0x30:], f.vmpl)
	le32(r[0x34:], 1)
	le64(r[0x38:], f.current)
	le64(r[0x40:], 0x25)
	le32(r[0x48:], f.signerInfo)
	for i := range 32 {
		r[0x50+i] = 0xa0
		r[0x70+i] = 0xb0
	}
	for i := range 48 {
		r[0x90+i] = 0x5c
	}
	copy(r[0xc0:], f.hostData[:])
	le64(r[0x180:], f.reported)
	copy(r[0x188:], f.cpuid[:])
	copy(r[0x1a0:], f.chip)
	le64(r[0x1e0:], f.committed)
	r[0x1e8], r[0x1e9], r[0x1ea] = f.build, f.minor, f.major
	r[0x1ec], r[0x1ed], r[0x1ee] = f.cbuild, f.cminor, f.cmajor
	le64(r[0x1f0:], f.launch)
	rr, ss, err := signer.Sign(abi.SignedComponent(r))
	if err != nil {
		t.Fatal(err)
	}
	if err := abi.SetSignature(rr, ss, r); err != nil {
		t.Fatal(err)
	}
	return r
}

func buildCRL(t *testing.T, signer *sevtest.AmdSigner, thisUpdate, nextUpdate time.Time, revoked ...*big.Int) []byte {
	t.Helper()
	var entries []x509.RevocationListEntry
	for _, serial := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: thisUpdate})
	}
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		SignatureAlgorithm: x509.SHA384WithRSAPSS, Number: big.NewInt(1), ThisUpdate: thisUpdate, NextUpdate: nextUpdate,
		RevokedCertificateEntries: entries,
	}, signer.Ark, signer.Keys.Ark)
	if err != nil {
		t.Fatal(err)
	}
	return crl
}

func testRoots(signer *sevtest.AmdSigner) func() (*trust.AMDRootCerts, error) {
	return func() (*trust.AMDRootCerts, error) {
		roots := new(trust.AMDRootCerts)
		if err := roots.Decode(signer.Ask.Raw, signer.Ark.Raw); err != nil {
			return nil, err
		}
		roots.ProductLine = "Turin"
		return roots, nil
	}
}

func newFixture(t *testing.T, f reportFields) fixture {
	signer := newSigner(t, f.reported, f.chip)
	return fixture{signer, buildReport(t, signer, f), buildCRL(t, signer, testNow.Add(-time.Hour), testNow.Add(7*24*time.Hour))}
}

func (x fixture) input() input {
	return input{Report: base64.StdEncoding.EncodeToString(x.report), VCEK: base64.StdEncoding.EncodeToString(x.signer.Vcek.Raw),
		CRL: base64.StdEncoding.EncodeToString(x.crl), HostData: hex.EncodeToString(testHost[:])}
}

func TestAuthenticatedReportFields(t *testing.T) {
	x := newFixture(t, goodFields())
	got, err := appraise(x.input(), testRoots(x.signer), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if got.CPU != "1a/02/01" || got.ChipID != hex.EncodeToString(testChip) || got.Build != 10 || got.API != [2]uint32{1, 58} ||
		got.Current != [5]uint8{3, 3, 8, 0x76, 1} || got.Launch != got.Current || got.Reported != got.Current || got.Committed != got.Current ||
		got.HostData != hex.EncodeToString(testHost[:]) || got.ReportData != strings.Repeat("a0", 32)+strings.Repeat("b0", 32) ||
		got.Measurement != strings.Repeat("5c", 48) || got.Policy != "0x30000" || got.Version != 5 {
		t.Fatalf("unexpected fields: %+v", got)
	}
}

func TestPinnedRootsRejectTestChain(t *testing.T) {
	x := newFixture(t, goodFields())
	raw, _ := json.Marshal(x.input())
	var out bytes.Buffer
	if run(bytes.NewReader(raw), &out, testNow) == 0 || !strings.Contains(out.String(), `"failure":"TEE_CPU_POLICY_REJECTED"`) {
		t.Fatalf("a non-AMD chain was accepted: %s", out.String())
	}
	if _, err := appraise(x.input(), pinnedRoots, testNow); err == nil {
		t.Fatal("pinned roots accepted a test-only chain")
	}
}

func TestPinnedChainIsAMDTurin(t *testing.T) {
	roots, err := pinnedRoots()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		cert *x509.Certificate
		cn   string
		sum  string
	}{
		{roots.ProductCerts.Ark, "ARK-Turin", "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a"},
		{roots.ProductCerts.Ask, "SEV-Turin", "5b77ef5fe7a7a004fd9032668fba9d0fda22f88c4442069a479636a6ae3b3185"},
	} {
		sum := sha256.Sum256(c.cert.Raw)
		if c.cert.Subject.CommonName != c.cn || hex.EncodeToString(sum[:]) != c.sum {
			t.Fatalf("pinned %s is %s %x", c.cn, c.cert.Subject.CommonName, sum)
		}
	}
}

func TestRejectsTamperingAndPolicyViolations(t *testing.T) {
	below := func(tcb uint64) func(*reportFields) {
		return func(f *reportFields) { f.reported, f.current, f.committed = tcb, tcb, tcb }
	}
	cases := []struct {
		name, want string
		mutate     func(*reportFields)
	}{
		{"debug guest", "unauthorized debug", func(f *reportFields) { f.policy |= 1 << 19 }},
		{"migration agent", "unauthorized migration agent", func(f *reportFields) { f.policy |= 1 << 18 }},
		{"VMPL 1", "VMPL 1 is not 0", func(f *reportFields) { f.vmpl = 1 }},
		{"provisional TCB", "COMMITTED_TCB", func(f *reportFields) { f.committed = turinTCB(1, 3, 3, 7, 0x76) }},
		{"provisional build", "committed build number", func(f *reportFields) { f.cbuild = 9 }},
		{"provisional API", "committed API version", func(f *reportFields) { f.cminor = 57 }},
		{"SNP below minimum", "lower than the policy minimum TCB", below(turinTCB(1, 3, 3, 3, 0x76))},
		{"microcode below minimum", "lower than the policy minimum TCB", below(turinTCB(1, 3, 3, 8, 0x50))},
		{"FMC below minimum", "lower than the policy minimum TCB", below(turinTCB(0, 3, 3, 8, 0x76))},
		{"bootloader below minimum", "lower than the policy minimum TCB", below(turinTCB(1, 0, 3, 8, 0x76))},
		{"TEE below minimum", "lower than the policy minimum TCB", below(turinTCB(1, 3, 0, 8, 0x76))},
		{"launch below minimum", "minimum launch TCB", func(f *reportFields) { f.launch = turinTCB(1, 3, 3, 3, 0x76) }},
		{"API below minimum", "less than the required minimum (1.58)", func(f *reportFields) { f.minor, f.cminor = 55, 55 }},
		{"Genoa CPUID", "unsupported CPUID", func(f *reportFields) { f.cpuid = [3]byte{0x19, 0x11, 0x01} }},
		{"Turin Dense CPUID", "unsupported CPUID", func(f *reportFields) { f.cpuid = [3]byte{0x1a, 0x11, 0x00} }},
		{"report version 2", "mbz range", func(f *reportFields) { f.version = 2 }},
		{"masked chip", "unmasked VCEK", func(f *reportFields) { f.signerInfo = 1 << 1 }},
		{"VLEK signer", "unmasked VCEK", func(f *reportFields) { f.signerInfo = 1 << 2 }},
		{"other HOST_DATA", "HOST_DATA", func(f *reportFields) { f.hostData[0] ^= 1 }},
		{"zero CHIP_ID", "CHIP_ID", func(f *reportFields) { f.chip = make([]byte, 8) }},
		{"nonzero CHIP_ID padding", "CHIP_ID", func(f *reportFields) { f.chip = append(append(bytes.Clone(testChip), make([]byte, 55)...), 1) }},
		{"current below reported", "CURRENT_TCB", func(f *reportFields) {
			f.current, f.committed = turinTCB(1, 3, 3, 7, 0x76), turinTCB(1, 3, 3, 7, 0x76)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := goodFields()
			c.mutate(&f)
			signer := newSigner(t, f.reported, testChip)
			x := fixture{signer, buildReport(t, signer, f), buildCRL(t, signer, testNow.Add(-time.Hour), testNow.Add(time.Hour))}
			got, err := appraise(x.input(), testRoots(signer), testNow)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v (%+v)", c.want, err, got)
			}
		})
	}
}

func TestRejectsSignatureAndCollateralFailures(t *testing.T) {
	base := newFixture(t, goodFields())
	other := newSignerWithKeys(t, goodTCB, testChip, otherKeys(t))
	type setup = func(t *testing.T) (input, func() (*trust.AMDRootCerts, error), time.Time)
	want := map[string]string{
		"signed field changed": "signature verification", "unsigned trailer changed": "mbz range", "VCEK of another chip": "HWID",
		"VCEK for another TCB": "REPORTED_TCB", "VCEK from another root": "unknown authority", "revoked ASK": "ASK was revoked",
		"CRL from another ARK": "CRL is not signed by ARK", "expired CRL": "validity window", "CRL not yet valid": "validity window",
	}
	cases := map[string]setup{
		"signed field changed": func(t *testing.T) (input, func() (*trust.AMDRootCerts, error), time.Time) {
			x := base
			x.report = bytes.Clone(base.report)
			x.report[0x90] ^= 1
			return x.input(), testRoots(base.signer), testNow
		},
		"unsigned trailer changed": func(t *testing.T) (input, func() (*trust.AMDRootCerts, error), time.Time) {
			x := base
			x.report = bytes.Clone(base.report)
			x.report[abi.ReportSize-1] = 1
			return x.input(), testRoots(base.signer), testNow
		},
		"VCEK of another chip": func(t *testing.T) (input, func() (*trust.AMDRootCerts, error), time.Time) {
			s := newSigner(t, goodTCB, []byte{1, 2, 3, 4, 5, 6, 7, 8})
			x := fixture{s, buildReport(t, s, goodFields()), buildCRL(t, s, testNow.Add(-time.Hour), testNow.Add(time.Hour))}
			return x.input(), testRoots(s), testNow
		},
		"VCEK for another TCB": func(t *testing.T) (input, func() (*trust.AMDRootCerts, error), time.Time) {
			s := newSigner(t, turinTCB(1, 3, 3, 9, 0x76), testChip)
			x := fixture{s, buildReport(t, s, goodFields()), buildCRL(t, s, testNow.Add(-time.Hour), testNow.Add(time.Hour))}
			return x.input(), testRoots(s), testNow
		},
		"VCEK from another root": func(t *testing.T) (input, func() (*trust.AMDRootCerts, error), time.Time) {
			in := base.input()
			in.VCEK = base64.StdEncoding.EncodeToString(other.Vcek.Raw)
			return in, testRoots(base.signer), testNow
		},
		"revoked ASK": func(t *testing.T) (input, func() (*trust.AMDRootCerts, error), time.Time) {
			x := base
			x.crl = buildCRL(t, base.signer, testNow.Add(-time.Hour), testNow.Add(time.Hour), base.signer.Ask.SerialNumber)
			return x.input(), testRoots(base.signer), testNow
		},
		"CRL from another ARK": func(t *testing.T) (input, func() (*trust.AMDRootCerts, error), time.Time) {
			x := base
			x.crl = buildCRL(t, other, testNow.Add(-time.Hour), testNow.Add(time.Hour))
			return x.input(), testRoots(base.signer), testNow
		},
		"expired CRL": func(t *testing.T) (input, func() (*trust.AMDRootCerts, error), time.Time) {
			return base.input(), testRoots(base.signer), testNow.Add(8 * 24 * time.Hour)
		},
		"CRL not yet valid": func(t *testing.T) (input, func() (*trust.AMDRootCerts, error), time.Time) {
			return base.input(), testRoots(base.signer), testNow.Add(-2 * time.Hour)
		},
	}
	for name, prepare := range cases {
		t.Run(name, func(t *testing.T) {
			in, roots, now := prepare(t)
			got, err := appraise(in, roots, now)
			if err == nil || !strings.Contains(err.Error(), want[name]) {
				t.Fatalf("want %q, got %v (%+v)", want[name], err, got)
			}
		})
	}
	if _, err := appraise(base.input(), testRoots(base.signer), testNow); err != nil {
		t.Fatalf("the unmodified fixture must pass: %v", err)
	}
}

func TestCRLAuthenticationIndependentOfReport(t *testing.T) {
	x := newFixture(t, goodFields())
	roots := testRoots(x.signer)
	newList := buildCRL(t, x.signer, testNow.Add(-time.Minute), testNow.Add(time.Hour), x.signer.Ask.SerialNumber)
	x.crl = newList
	if _, err := appraise(x.input(), roots, testNow); err == nil || !strings.Contains(err.Error(), "ASK was revoked") {
		t.Fatalf("expected an authenticated ASK revocation, got %v", err)
	}
	if err := authenticateCRL(newList, roots, testNow); err != nil {
		t.Fatalf("a CRL that revokes the ASK must still advance the floor: %v", err)
	}
	if err := authenticateCRL(newList, pinnedRoots, testNow); err == nil {
		t.Fatal("production ARK accepted a synthetic signature")
	}
	for _, at := range []time.Time{testNow.Add(-2 * time.Minute), testNow.Add(time.Hour)} {
		if err := authenticateCRL(newList, roots, at); err == nil {
			t.Fatal("accepted a CRL outside its validity window")
		}
	}
	if err := authenticateCRL(append(bytes.Clone(newList), 0), roots, testNow); err == nil {
		t.Fatal("accepted trailing bytes")
	}
	newList[len(newList)-1] ^= 1
	if err := authenticateCRL(newList, roots, testNow); err == nil {
		t.Fatal("accepted a tampered CRL")
	}
}

func TestRejectInvalidInput(t *testing.T) {
	good := newFixture(t, goodFields()).input()
	raw, _ := json.Marshal(good)
	fields := map[string]any{}
	json.Unmarshal(raw, &fields)
	with := func(name string, value any) string {
		copy := map[string]any{}
		for k, v := range fields {
			copy[k] = v
		}
		if value == nil {
			delete(copy, name)
		} else {
			copy[name] = value
		}
		out, _ := json.Marshal(copy)
		return string(out)
	}
	for name, text := range map[string]string{
		"empty":            `{}`,
		"two values":       string(raw) + " {}",
		"duplicate member": strings.Replace(string(raw), `{"report":`, `{"report":"","report":`, 1),
		"unknown member":   with("allowOutdated", true),
		"missing CRL":      with("crl", nil),
		"uppercase host":   with("hostData", strings.ToUpper(good.HostData)),
		"short host":       with("hostData", good.HostData[:62]),
		"unpadded base64":  with("vcek", strings.TrimRight(good.VCEK, "=")+"\n"),
		"short report":     with("report", base64.StdEncoding.EncodeToString(make([]byte, 0x4a0-1))),
		"oversized":        strings.Repeat(" ", maxInputBytes+1),
	} {
		var out bytes.Buffer
		if run(strings.NewReader(text), &out, testNow) == 0 {
			t.Fatalf("%s: accepted", name)
		}
	}
}
