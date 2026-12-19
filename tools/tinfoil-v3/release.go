package main

import (
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"regexp"
	"strings"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	sigverify "github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/internal/policy"
)

//go:embed trusted_root.json
var roots []byte

const (
	statementType = "https://in-toto.io/Statement/v1"
	slsaType      = "https://slsa.dev/provenance/v1"
	cvmRepo       = "tinfoilsh/cvmimage"
	issuer        = "https://token.actions.githubusercontent.com"
	ownerID       = "168487856"
)

type authority struct{ repo, id, workflow string }

var (
	inferenceBuild = authority{publisher, "1478504472", "containers.yml"}
	guestBuild     = authority{cvmRepo, "902195777", "release.yml"}
	platformBuild  = authority{cvmRepo, "902195777", "platform-release.yml"}
	runPattern     = regexp.MustCompile(`^/actions/runs/[1-9][0-9]*/attempts/[1-9][0-9]*$`)
	badRelease     = errors.New("TEE_PUBLIC_BUILD_SIGNATURE_REJECTED")
)

func digestOf(b []byte) string {
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

func (a authority) url() string              { return "https://github.com/" + a.repo }
func (a authority) path() string             { return ".github/workflows/" + a.workflow }
func (a authority) signer(ref string) string { return a.url() + "/" + a.path() + "@" + ref }

func (a authority) predicate(ref, commit, run string) map[string]any {
	return map[string]any{
		"buildDefinition": map[string]any{
			"buildType":            "https://actions.github.io/buildtypes/workflow/v1",
			"externalParameters":   map[string]any{"workflow": map[string]string{"ref": ref, "repository": a.url(), "path": a.path()}},
			"internalParameters":   map[string]any{"github": map[string]string{"event_name": "push", "repository_id": a.id, "repository_owner_id": ownerID, "runner_environment": "github-hosted"}},
			"resolvedDependencies": []any{map[string]any{"uri": "git+" + a.url() + "@" + ref, "digest": map[string]string{"gitCommit": commit}}},
		},
		"runDetails": map[string]any{"builder": map[string]string{"id": a.signer(ref)}, "metadata": map[string]string{"invocationId": run}},
	}
}

func (a authority) checkStatement(payload []byte, ref, commit, run string, want map[string]string) (jsontext.Value, error) {
	var s struct {
		Type          string         `json:"_type"`
		PredicateType string         `json:"predicateType"`
		Predicate     jsontext.Value `json:"predicate"`
		Subject       []struct {
			Name   string            `json:"name"`
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
	}
	if len(want) == 0 || json.Unmarshal(payload, &s, json.RejectUnknownMembers(true)) != nil || s.Type != statementType || len(s.Subject) > 32 || (a != guestBuild && len(s.Subject) != 1) {
		return nil, badRelease
	}
	subjects := map[string]string{}
	for _, sub := range s.Subject {
		if sub.Name == "" || subjects[sub.Name] != "" || len(sub.Digest) != 1 || !sha.MatchString(sub.Digest["sha256"]) {
			return nil, badRelease
		}
		subjects[sub.Name] = sub.Digest["sha256"]
	}
	for name, digest := range want {
		if !sha.MatchString(digest) || subjects[name] != digest {
			return nil, badRelease
		}
	}
	if a == platformBuild {
		if s.PredicateType != policy.ArtifactFormatV2 {
			return nil, badRelease
		}
	} else {
		expected, err := json.Marshal(a.predicate(ref, commit, run))
		v := jsontext.Value(expected)
		if err != nil || v.Canonicalize() != nil || s.PredicateType != slsaType || !matchesSource(s.Predicate, v) {
			return nil, badRelease
		}
	}
	return s.Predicate, nil
}

type releaseProof struct {
	commit    string
	predicate jsontext.Value
}

func (a authority) accepts(ext certificate.Extensions, ref string) bool {
	return !(ext.SourceRepositoryURI != a.url() || ext.SourceRepositoryIdentifier != a.id || ext.SourceRepositoryOwnerIdentifier != ownerID ||
		ext.SourceRepositoryRef != ref || ext.SourceRepositoryVisibilityAtSigning != "public" || ext.RunnerEnvironment != "github-hosted" ||
		ext.BuildSignerURI != a.signer(ref) || !commitID.MatchString(ext.SourceRepositoryDigest) || ext.BuildSignerDigest != ext.SourceRepositoryDigest ||
		!strings.HasPrefix(ext.RunInvocationURI, a.url()) || !runPattern.MatchString(strings.TrimPrefix(ext.RunInvocationURI, a.url())))
}

func (a authority) authenticate(raw jsontext.Value, ref string, want map[string]string) (releaseProof, error) {
	var bad releaseProof
	tag := ref
	if a == platformBuild {
		if !strings.HasPrefix(ref, "refs/tags/platform-") {
			return bad, badRelease
		}
		tag = strings.Replace(ref, "tags/platform-", "tags/", 1)
	}
	if !refPattern.MatchString(tag) || len(raw) > 2<<20 || !raw.IsValid() {
		return bad, badRelease
	}
	var b bundle.Bundle
	if b.UnmarshalJSON(raw) != nil || b.GetMediaType() != "application/vnd.dev.sigstore.bundle.v0.3+json" || len(b.GetDsseEnvelope().GetSignatures()) != 1 || b.GetDsseEnvelope().GetPayloadType() != "application/vnd.in-toto+json" {
		return bad, badRelease
	}
	vm := b.GetVerificationMaterial()
	if len(vm.GetTlogEntries()) != 1 || vm.GetTlogEntries()[0].GetInclusionProof().GetCheckpoint() == nil {
		return bad, badRelease
	}
	cert, err := x509.ParseCertificate(vm.GetCertificate().GetRawBytes())
	if err != nil || len(cert.URIs) != 1 || cert.URIs[0].String() != a.signer(ref) {
		return bad, badRelease
	}
	ext, err := certificate.ParseExtensions(cert.Extensions)
	if err != nil || !a.accepts(ext, ref) {
		return bad, badRelease
	}
	predicate, err := a.checkStatement(b.GetDsseEnvelope().GetPayload(), ref, ext.SourceRepositoryDigest, ext.RunInvocationURI, want)
	if err != nil {
		return bad, err
	}
	trusted, err := root.NewTrustedRootFromJSON(roots)
	if err != nil {
		return bad, badRelease
	}
	verifier, err := sigverify.NewSignedEntityVerifier(trusted, sigverify.WithSignedCertificateTimestamps(1), sigverify.WithTransparencyLog(1), sigverify.WithObserverTimestamps(1))
	if err != nil {
		return bad, badRelease
	}
	identity, err := sigverify.NewShortCertificateIdentity(issuer, "", a.signer(ref), "")
	if err != nil {
		return bad, badRelease
	}
	// The whole DSSE payload is signed; checkStatement bound every named
	// subject above. The library also requires an artifact digest.
	for _, digest := range want {
		d, _ := hex.DecodeString(digest)
		verified, err := verifier.Verify(&b, sigverify.NewPolicy(sigverify.WithArtifactDigest("sha256", d), sigverify.WithCertificateIdentity(identity)))
		if err != nil || verified.Statement == nil {
			return bad, badRelease
		}
		break
	}
	return releaseProof{ext.SourceRepositoryDigest, predicate}, nil
}
