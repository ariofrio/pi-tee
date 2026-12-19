package main

import (
	"encoding/json/v2"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"strings"
	"testing"
)

func TestReleaseIdentity(t *testing.T) {
	a := inferenceBuild
	ref := "refs/tags/v1.2.3"
	sha := strings.Repeat("a", 40)
	ext := certificate.Extensions{SourceRepositoryURI: a.url(), SourceRepositoryIdentifier: a.id, SourceRepositoryOwnerIdentifier: ownerID,
		SourceRepositoryRef: ref, SourceRepositoryVisibilityAtSigning: "public", RunnerEnvironment: "github-hosted",
		BuildSignerURI: a.signer(ref), BuildSignerDigest: sha, SourceRepositoryDigest: sha, RunInvocationURI: a.url() + "/actions/runs/123/attempts/1"}
	if !a.accepts(ext, ref) {
		t.Fatal("exact release identity")
	}
	for _, change := range []func(*certificate.Extensions){
		func(x *certificate.Extensions) { x.BuildSignerDigest = strings.Repeat("b", 40) },
		func(x *certificate.Extensions) { x.RunnerEnvironment = "self-hosted" },
		func(x *certificate.Extensions) { x.SourceRepositoryRef = "refs/heads/main" },
		func(x *certificate.Extensions) { x.SourceRepositoryURI = guestBuild.url() },
		func(x *certificate.Extensions) { x.SourceRepositoryIdentifier = "1" },
		func(x *certificate.Extensions) { x.SourceRepositoryVisibilityAtSigning = "private" },
		func(x *certificate.Extensions) { x.BuildSignerURI = guestBuild.signer(ref) },
		func(x *certificate.Extensions) { x.RunInvocationURI += "?x" },
	} {
		x := ext
		change(&x)
		if a.accepts(x, ref) {
			t.Fatal("accepted substituted release identity")
		}
	}
}
func TestPublisherScope(t *testing.T) {
	a := inferenceBuild
	ref := "refs/tags/v1.2.3"
	commit := strings.Repeat("b", 40)
	digest := strings.Repeat("a", 64)
	run := "https://github.com/" + publisher + "/actions/runs/123/attempts/1"
	payload, _ := json.Marshal(map[string]any{"_type": statementType, "predicateType": slsaType, "subject": []any{map[string]any{"name": imageName, "digest": map[string]string{"sha256": digest}}}, "predicate": a.predicate(ref, commit, run)})
	if _, err := a.checkStatement(payload, ref, commit, run, map[string]string{imageName: digest}); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{commit, run, digest, "containers.yml", publisher, "tags/", "push", "github-hosted", slsaType, "gitCommit", imageName, "1478504472"} {
		if _, err := a.checkStatement([]byte(strings.Replace(string(payload), value, value+"bad", 1)), ref, commit, run, map[string]string{imageName: digest}); err == nil {
			t.Errorf("accepted altered %s", value)
		}
	}
	if _, err := a.authenticate(payload, ref, map[string]string{imageName: digest}); err == nil {
		t.Fatal("no signature")
	}
}
