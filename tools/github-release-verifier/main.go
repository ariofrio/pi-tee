// Offline verifier for GitHub's immutable Privatemode releases.
package main

import (
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

//go:embed github_trusted_root.json
var githubRoot []byte

const repo = "edgelesssys/privatemode-public"
const releasesSAN = "https://dotcom.releases.github.com"

type release struct {
	Tag string `json:"tag"`
	ID  string `json:"id"`
}

var rejected = errors.New("release rejected")
var version = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
var commit = regexp.MustCompile(`^[a-f0-9]{40}$`)
var releaseID = regexp.MustCompile(`^[1-9][0-9]{0,15}$`)

func verifyRelease(trust root.TrustedMaterial, digest string, raw []byte) (release, error) {
	hash, err := hex.DecodeString(digest)
	if err != nil || len(hash) != 32 {
		return release{}, rejected
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(raw); err != nil {
		return release{}, err
	}
	vm := b.GetVerificationMaterial()
	if b.MediaType != "application/vnd.dev.sigstore.bundle.v0.3+json" || len(vm.GetTlogEntries()) != 0 || len(vm.GetTimestampVerificationData().GetRfc3161Timestamps()) != 1 || len(b.GetDsseEnvelope().GetSignatures()) != 1 || b.GetDsseEnvelope().GetPayloadType() != "application/vnd.in-toto+json" {
		return release{}, rejected
	}
	cert, err := x509.ParseCertificate(vm.GetCertificate().GetRawBytes())
	if err != nil || cert.IsCA || cert.Subject.CommonName != "Attester" || len(cert.URIs) != 1 || cert.URIs[0].String() != releasesSAN {
		return release{}, rejected
	}

	// GitHub's release signer has no OIDC issuer extension. As in gh release
	// verify-asset, require the releases SAN under GitHub's own Fulcio and TSA.
	identity, err := verify.NewShortCertificateIdentity("", ".*", releasesSAN, "")
	if err != nil {
		return release{}, err
	}
	verifier, err := verify.NewVerifier(trust, verify.WithSignedTimestamps(1))
	if err != nil {
		return release{}, err
	}
	verified, err := verifier.Verify(&b, verify.NewPolicy(verify.WithArtifactDigest("sha256", hash), verify.WithCertificateIdentity(identity)))
	if err != nil {
		return release{}, err
	}
	if len(verified.VerifiedTimestamps) != 1 || verified.VerifiedTimestamps[0].Timestamp.After(time.Now()) {
		return release{}, rejected
	}
	s := verified.Statement
	if s.GetType() != "https://in-toto.io/Statement/v1" || s.GetPredicateType() != "https://in-toto.io/attestation/release/v0.2" {
		return release{}, rejected
	}
	p := s.GetPredicate().GetFields()
	tag, id := p["tag"].GetStringValue(), p["databaseId"].GetStringValue()
	purl := "pkg:github/" + repo + "@" + tag
	if !version.MatchString(tag) || !releaseID.MatchString(id) || p["repository"].GetStringValue() != repo || p["purl"].GetStringValue() != purl ||
		p["ownerId"].GetStringValue() != "58512657" || p["repositoryId"].GetStringValue() != "934881228" || p["packageId"].GetStringValue() != "934881228" {
		return release{}, rejected
	}

	// WithArtifactDigest alone accepts a matching digest on any subject.
	var foundTag, foundAsset bool
	for _, subject := range s.GetSubject() {
		if subject.GetUri() != "" {
			if foundTag || subject.GetUri() != purl || subject.GetName() != "" || !commit.MatchString(subject.GetDigest()["sha1"]) {
				return release{}, rejected
			}
			foundTag = true
		} else if subject.GetName() == "manifest.json" {
			if foundAsset || subject.GetDigest()["sha256"] != digest {
				return release{}, rejected
			}
			foundAsset = true
		}
	}
	if !foundTag || !foundAsset {
		return release{}, rejected
	}
	return release{tag, id}, nil
}

func main() {
	const limit = 2 << 20
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, limit+1))
	if err != nil || len(raw) > limit || len(os.Args) != 2 {
		os.Exit(1)
	}
	trust, err := root.NewTrustedRootFromJSON(githubRoot)
	if err != nil {
		os.Exit(1)
	}
	result, err := verifyRelease(trust, os.Args[1], raw)
	if err != nil || json.NewEncoder(os.Stdout).Encode(result) != nil {
		os.Exit(1)
	}
}
