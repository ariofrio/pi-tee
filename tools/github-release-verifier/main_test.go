package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/sigstore/sigstore-go/pkg/root"
)

const digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const statement = `{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://in-toto.io/attestation/release/v0.2",
"predicate":{"repository":"edgelesssys/privatemode-public","ownerId":"58512657","repositoryId":"934881228","packageId":"934881228","databaseId":"123","tag":"v2.0.1","purl":"pkg:github/edgelesssys/privatemode-public@v2.0.1"},
"subject":[{"uri":"pkg:github/edgelesssys/privatemode-public@v2.0.1","digest":{"sha1":"abcdef0123456789abcdef0123456789abcdef01"}},{"name":"manifest.json","digest":{"sha256":"` + digest + `"}}]}`

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

// Short-lived, independent test roots; no test key or trust override in the command.
func issue(name string, parent *x509.Certificate, key *ecdsa.PrivateKey, san string) (*x509.Certificate, *ecdsa.PrivateKey) {
	private := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name, Organization: []string{"GitHub, Inc."}}, BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	if parent == nil {
		c.IsCA = true
		c.KeyUsage = x509.KeyUsageCertSign
		parent, key = c, private
	} else if san != "" {
		c.URIs = []*url.URL{must(url.Parse(san))}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	} else {
		c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: must(asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}}))}}
	}
	return must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, c, parent, private.Public(), key)))), private
}

type authorities struct {
	root.BaseTrustedMaterial
	signer, tsa *x509.Certificate
	tsaLeaf     *x509.Certificate
}

func (a authorities) FulcioCertificateAuthorities() []root.CertificateAuthority {
	return []root.CertificateAuthority{&root.FulcioCertificateAuthority{Root: a.signer}}
}
func (a authorities) TimestampingAuthorities() []root.TimestampingAuthority {
	return []root.TimestampingAuthority{&root.SigstoreTimestampingAuthority{Root: a.tsa, Leaf: a.tsaLeaf}}
}

func TestVerify(t *testing.T) {
	ca, caKey := issue("CA", nil, nil, "")
	tsa, tsaKey := issue("TSA", nil, nil, "")
	leaf, key := issue("timestamp", tsa, tsaKey, "")
	trust := authorities{signer: ca, tsa: tsa, tsaLeaf: leaf}
	for _, tc := range []struct{ name, from, to string }{
		{"valid", "", ""},
		{"repo", "edgelesssys", "other"},
		{"repo ID", "934881228", "934881229"},
		{"tag", `"tag":"v2`, `"tag":"v1`},
		{"purl", "@v2", "@v3"},
		{"asset", "manifest.json", "other.json"},
		{"digest", digest, strings.Repeat("0", 64)},
		{"predicate", "release/v0.2", "release/v0.1"},
		{"missing timestamp", "", ""},
		{"wrong timestamp", "", ""},
		{"signature", "", ""},
		{"untrusted cert", "", ""},
		{"SAN", "", ""},
		{"CN", "", ""},
		{"future timestamp", "", ""},
		{"subject tag", `"uri":"pkg:github/edgelesssys/privatemode-public@v2`, `"uri":"pkg:github/edgelesssys/privatemode-public@v3`},
		{"ambiguous manifest", `{"name":"manifest.json"`, `{"name":"manifest.json","digest":{"sha256":"` + digest + `"}},{"name":"manifest.json"`},
		{"digest on another asset", `{"name":"manifest.json"`, `{"name":"manifest.json","digest":{"sha256":"` + strings.Repeat("0", 64) + `"}},{"name":"other.json"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer, signerKey := ca, caKey
			if tc.name == "untrusted cert" {
				signer, signerKey = issue("CA", nil, nil, "")
			}
			san, cn := "https://dotcom.releases.github.com", "Attester"
			if tc.name == "SAN" {
				san += ".example"
			}
			if tc.name == "CN" {
				cn = "Not Attester"
			}
			cert, priv := issue(cn, signer, signerKey, san)
			payload := []byte(strings.Replace(statement, tc.from, tc.to, 1))
			const typ = "application/vnd.in-toto+json"
			hash := sha256.Sum256(dsse.PAE(typ, payload))
			sig := must(ecdsa.SignASN1(rand.Reader, priv, hash[:]))
			if tc.name == "signature" {
				sig[0] ^= 1
			}
			imprint := sha256.Sum256(sig)
			if tc.name == "wrong timestamp" {
				imprint[0] ^= 1
			}
			stamp := timestamp.Timestamp{HashAlgorithm: crypto.SHA256, HashedMessage: imprint[:], Time: time.Now(), Policy: asn1.ObjectIdentifier{1, 2, 3, 4}}
			if tc.name == "future timestamp" {
				stamp.Time = stamp.Time.Add(time.Minute * 30)
			}
			ts := must(stamp.CreateResponseWithOpts(leaf, key, crypto.SHA256))
			type obj = map[string]any
			material := obj{"certificate": obj{"rawBytes": cert.Raw}, "timestampVerificationData": obj{"rfc3161Timestamps": []obj{{"signedTimestamp": ts}}}}
			if tc.name == "missing timestamp" {
				delete(material, "timestampVerificationData")
			}
			data := must(json.Marshal(obj{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": material, "dsseEnvelope": obj{"payloadType": typ, "payload": payload, "signatures": []obj{{"sig": sig}}}}))
			result, err := verifyRelease(&trust, digest, data)
			if tc.name == "valid" {
				if err != nil || result.Tag != "v2.0.1" || result.ID != "123" {
					t.Fatalf("valid: %+v %v", result, err)
				}
			} else if err == nil {
				t.Fatal("accepted invalid evidence")
			}
		})
	}
}
