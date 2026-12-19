// Command tinfoil-v3 is a networkless verifier. It never returns keys or
// grants GPU credit. Only the caller can bind fresh keys to a transport.
package main

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"time"
)

func run(r io.Reader, w io.Writer, now time.Time, args ...string) (exit int) {
	defer func() {
		if recover() != nil {
			fmt.Fprintln(w, badEnvelope)
			exit = 1
		}
	}()
	const limit = 64 << 20
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	var in input
	if err != nil || len(b) > limit || json.Unmarshal(b, &in, json.RejectUnknownMembers(true)) != nil {
		fmt.Fprintln(w, badEnvelope)
		return 1
	}
	var result any
	switch {
	case len(args) == 0:
		result, err = in.appraise(now)
	case len(args) == 1 && args[0] == "--inspect":
		result, err = in.inspect(now)
	default:
		err = badEnvelope
	}
	if err != nil {
		switch err {
		case badCPU, badEnvelope, badReceipt, badLaunch, badImage, badSource, badRelease, invalidConfig:
			fmt.Fprintln(w, err)
		default:
			fmt.Fprintln(w, badEnvelope)
		}
		return 1
	}
	if json.MarshalWrite(w, result) != nil {
		return 1
	}
	return 0
}
func main() { os.Exit(run(os.Stdin, os.Stdout, time.Now(), os.Args[1:]...)) }
