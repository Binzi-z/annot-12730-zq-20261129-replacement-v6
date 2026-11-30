// Command verify is the offline declassification verifier.
//
// It reads a synthetic corpus (regions, snapshot epochs, gaps, labels, source
// fingerprints and read-order credentials) and reports, on stdout as JSON:
//   - the maximal fragment that may be published in every compatible recovery
//     explanation (public_all),
//   - the fragment that must be retained (must_retain),
//   - the byte intervals that cannot be proven either way (unprovable),
//   - two independently replayable divergence witnesses, and
//   - which public proofs a delayed retraction would invalidate.
//
// Usage:
//
//	verify [-in fixture.json] [-out note.txt] [-witnesses]
//
// It only ever reads the synthetic metadata file; it never opens page payloads.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	fixture "example.invalid/localfixture"
)

func main() {
	in := flag.String("in", "fixture.json", "path to the synthetic corpus JSON")
	out := flag.String("out", "", "optional path to also write the JSON report")
	wit := flag.Bool("witnesses", false, "print the two divergence witnesses readably")
	flag.Parse()

	raw, err := os.ReadFile(*in)
	if err != nil {
		fmt.Fprintf(os.Stderr, "verify: read %s: %v\n", *in, err)
		os.Exit(2)
	}
	corpus, err := fixture.LoadInput(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "verify: parse %s: %v\n", *in, err)
		os.Exit(2)
	}
	sol := fixture.Analyze(corpus)

	blob, err := json.MarshalIndent(sol, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "verify: encode report: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(blob))
	if *out != "" {
		if err := os.WriteFile(*out, append(blob, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "verify: write %s: %v\n", *out, err)
			os.Exit(1)
		}
	}
	if sol.Error != "" {
		os.Exit(3)
	}
	if *wit {
		printWitnesses(sol)
	}
}

func printWitnesses(sol fixture.Solution) {
	if len(sol.Witnesses) == 0 {
		fmt.Fprintln(os.Stderr, "no divergence witnesses (no contested interval)")
		return
	}
	fmt.Fprintln(os.Stderr, "\nDivergence witnesses:")
	for i, w := range sol.Witnesses {
		state := "withheld"
		if w.Exposed {
			state = "public"
		}
		fmt.Fprintf(os.Stderr, "  #%d [%s] interval=[%d,%d) => %s (sig %s)\n",
			i+1, w.Hypothesis, w.Interval.Start, w.Interval.End, state, w.Signature)
		for _, s := range w.Steps {
			fmt.Fprintf(os.Stderr, "      page %d %-8s epoch=%d label=%-10s sourced=%-5v role=%s\n",
				s.Page, s.Name, s.Epoch, s.Label, s.Sourced, s.Role)
		}
	}
}
