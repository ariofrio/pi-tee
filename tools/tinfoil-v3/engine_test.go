package main

import (
	"maps"
	"testing"
)

func TestEngineV021(t *testing.T) {
	root := maps.Clone(engines[0])
	root[".github"] = expectedEntry{"040000", "257042e80488dc1eb14675ef47eab068ae4f8a62"}
	root["sidecar"] = expectedEntry{"040000", "4ab0e62f00c149c61702dba18a2692b7f465f246"}
	root["tests"] = expectedEntry{"040000", "0166c75aac662a68af38212c28b2aba0790bf0ac"}
	root["vllm"] = expectedEntry{"040000", "62fdf67fd96d096c9d8abae039c86902f34381c8"}
	proof, id := checkoutProof(t, root)
	if err := proof.engine(id); err != nil {
		t.Fatal(err)
	}
}
