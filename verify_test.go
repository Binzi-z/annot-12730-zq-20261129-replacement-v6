package fixture

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// mustLoad parses an inline JSON corpus.
func mustLoad(t *testing.T, js string) Input {
	t.Helper()
	in, err := LoadInput([]byte(js))
	if err != nil {
		t.Fatalf("LoadInput: %v", err)
	}
	return in
}

// cover returns the verdict of a single byte, or "outside" if not in U.
func coverAt(sol Solution, b int) string {
	for _, iv := range sol.Classified {
		if iv.Start <= b && b < iv.End {
			return iv.Verdict.String()
		}
	}
	return "outside"
}

// assertBytes checks a per-byte verdict map against the classified sweep.
func assertBytes(t *testing.T, sol Solution, want map[int]string) {
	t.Helper()
	for b, w := range want {
		if got := coverAt(sol, b); got != w {
			t.Errorf("byte %d: got %s, want %s\nclassified=%v", b, got, w, sol.Classified)
		}
	}
}

func assertIntervals(t *testing.T, label string, got []Interval, want []Interval) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%s: got %v, want %v", label, got, want)
	}
}

// ---------------------------------------------------------------------------
// Cross-page splice, byte by byte.
// ---------------------------------------------------------------------------

func TestCrossPageSplice(t *testing.T) {
	// name "p" (public, sourced) covers [0,4); name "q" (restricted, sourced)
	// covers [2,6). Shared bytes [2,4) must stay restricted: a conservative
	// splice cannot publish bytes any covering name withholds.
	sol := Analyze(mustLoad(t, `{
	  "names":  ["p", "q"],
	  "pages":  [[0,4],[2,6]],
	  "epochs": [1,1],
	  "labels": ["public","restricted"],
	  "sources":["fp-p","fp-q"]
	}`))
	if sol.Error != "" {
		t.Fatal(sol.Error)
	}
	assertBytes(t, sol, map[int]string{
		0: "public", // p only
		1: "public", // p only
		2: "retain", // p + q, q restricted
		3: "retain", // p + q
		4: "retain", // q only
		5: "retain", // q only
	})
	assertIntervals(t, "public_all", sol.PublicAll, []Interval{{0, 2}})
	assertIntervals(t, "must_retain", sol.MustRetain, []Interval{{2, 6}})
}

// TestEpochReuseNoInherit: same page number "A", epoch 1 restricted over
// [0,10), epoch 2 public over [0,5). Bytes [5,10) are covered only by the old
// copy and must never inherit the new public label. Under the base reading the
// old copy is active (restricted); under the retraction reading it is the
// withdrawn old copy (uncovered). Either way they are not publishable, and
// because the two readings disagree they are unprovable rather than provably
// retained. Bytes [0,5) are contested between the two copies.
func TestEpochReuseNoInherit(t *testing.T) {
	sol := Analyze(mustLoad(t, `{
	  "names":  ["A","A"],
	  "pages":  [[0,10],[0,5]],
	  "epochs": [1,2],
	  "labels": ["restricted","public"],
	  "sources":["fp-old","fp-new"]
	}`))
	if sol.Error != "" {
		t.Fatal(sol.Error)
	}
	assertBytes(t, sol, map[int]string{
		0: "unprovable", // contested: old/restricted vs new/public
		4: "unprovable",
		5: "unprovable", // old copy only; never the new label
		9: "unprovable",
	})
	for _, iv := range sol.PublicAll {
		if iv.Start < 10 && iv.End > 5 {
			t.Errorf("public_all %v leaks old-only bytes [5,10)", iv)
		}
	}
	// The decisive requirement: nothing only the old copy covers is ever public.
	for b := 5; b < 10; b++ {
		if got := coverAt(sol, b); got == "public" {
			t.Fatalf("old-only byte %d wrongly public", b)
		}
	}
}

// TestOldOnlyTailNeverPublic guards a second arrangement of the same rule: with
// the newer public copy first in the input and the older restricted copy over a
// wider span, the old-only tail still never inherits the public label.
func TestOldOnlyTailNeverPublic(t *testing.T) {
	sol := Analyze(mustLoad(t, `{
	  "names":  ["A","A"],
	  "pages":  [[0,5],[0,10]],
	  "epochs": [2,1],
	  "labels": ["public","restricted"],
	  "sources":["fp-new","fp-old"]
	}`))
	if sol.Error != "" {
		t.Fatal(sol.Error)
	}
	for b := 5; b < 10; b++ {
		if got := coverAt(sol, b); got == "public" {
			t.Fatalf("old-only byte %d wrongly public", b)
		}
	}
}

// ---------------------------------------------------------------------------
// A missing independent source item can never prove publication.
// ---------------------------------------------------------------------------

func TestMissingSource(t *testing.T) {
	// "p" is labelled public but has an empty fingerprint: unprovable.
	// "q" restricted, sourced: retain.
	sol := Analyze(mustLoad(t, `{
	  "names":  ["p","q"],
	  "pages":  [[0,4],[0,4]],
	  "epochs": [1,1],
	  "labels": ["public","restricted"],
	  "sources":["","fp-q"]
	}`))
	if sol.Error != "" {
		t.Fatal(sol.Error)
	}
	assertBytes(t, sol, map[int]string{0: "retain", 3: "retain"})
	if len(sol.PublicAll) != 0 {
		t.Errorf("unsourced public label must not yield public_all: %v", sol.PublicAll)
	}
	// A lone unsourced public page is unprovable, not public.
	solo := Analyze(mustLoad(t, `{
	  "names":["p"],"pages":[[0,4]],"epochs":[1],
	  "labels":["public"],"sources":[""]
	}`))
	if solo.Error != "" {
		t.Fatal(solo.Error)
	}
	assertBytes(t, solo, map[int]string{0: "unprovable", 3: "unprovable"})
	assertIntervals(t, "unprovable", solo.Unprovable, []Interval{{0, 4}})
}

// ---------------------------------------------------------------------------
// Same-name generation reuse from a damaged index: two page numbers resolve to
// one digest version, so either may be the retracted old copy. This yields a
// genuine divergence with two independently replayable witnesses.
// ---------------------------------------------------------------------------

func TestDivergenceWitnesses(t *testing.T) {
	sol := Analyze(mustLoad(t, `{
	  "names":  ["A","A"],
	  "pages":  [[0,4],[0,4]],
	  "epochs": [2,2],
	  "labels": ["public","restricted"],
	  "sources":["fp-pub","fp-res"]
	}`))
	if sol.Error != "" {
		t.Fatal(sol.Error)
	}
	// Contested: withdrawing "restricted" publishes, withdrawing "public" does
	// not. Never guaranteed public, never provably restricted.
	assertBytes(t, sol, map[int]string{0: "unprovable", 3: "unprovable"})
	if len(sol.PublicAll) != 0 || len(sol.MustRetain) != 0 {
		t.Fatalf("expected wholly contested, got public=%v retain=%v", sol.PublicAll, sol.MustRetain)
	}
	if len(sol.Witnesses) != 2 {
		t.Fatalf("want 2 witnesses, got %d", len(sol.Witnesses))
	}
	w1, w2 := sol.Witnesses[0], sol.Witnesses[1]
	if Replay(w1) != w1.Exposed {
		t.Errorf("witness 1 does not replay: stored=%v replay=%v", w1.Exposed, Replay(w1))
	}
	if Replay(w2) != w2.Exposed {
		t.Errorf("witness 2 does not replay: stored=%v replay=%v", w2.Exposed, Replay(w2))
	}
	if w1.Exposed == w2.Exposed {
		t.Errorf("witnesses agree (%v); they must diverge on the interval", w1.Exposed)
	}
	if w1.Interval != w2.Interval {
		t.Errorf("witnesses target different intervals: %v vs %v", w1.Interval, w2.Interval)
	}
	if w1.Signature == w2.Signature {
		t.Errorf("witness signatures must differ")
	}
	// The exposing witness must have withdrawn the restricted copy.
	if !w1.Exposed {
		t.Fatalf("first witness should expose")
	}
}

// ---------------------------------------------------------------------------
// Replayability: a witness reconstructs its verdict from its own steps only.
// ---------------------------------------------------------------------------

func TestReplaySelfContained(t *testing.T) {
	w := DivergenceWitness{
		Interval: Interval{0, 4},
		Steps: []ReplayStep{
			{Name: "A", Epoch: 2, Label: "restricted", Sourced: true, Role: "cover"},
			{Name: "A", Epoch: 2, Label: "public", Sourced: true, Role: "cover"},
		},
	}
	if !Replay(w) {
		t.Error("last-read public+sourced must expose")
	}
	// Reverse the order: restricted is now last-read.
	w.Steps[0], w.Steps[1] = w.Steps[1], w.Steps[0]
	if Replay(w) {
		t.Error("last-read restricted must withhold")
	}
	// Missing source on the governor withholds.
	w.Steps[1].Sourced = false
	if Replay(w) {
		t.Error("unsourced governor must withhold")
	}
}

// ---------------------------------------------------------------------------
// A delayed retraction strips public proof from intervals that were public
// only because the newer copy was ordered to override the older one.
// ---------------------------------------------------------------------------

func TestDelayedRetractionLosesProof(t *testing.T) {
	// Same page "A": epoch 1 restricted, epoch 2 public, both over [0,100).
	// The read-order credential forces old-before-new, so under the base
	// family the public copy always governs -> [0,100) is public. A delayed
	// retraction of the newest epoch exposes the restricted old copy, so the
	// whole interval loses its public proof.
	sol := Analyze(mustLoad(t, `{
	  "names":  ["A","A"],
	  "pages":  [[0,100],[0,100]],
	  "epochs": [1,2],
	  "labels": ["restricted","public"],
	  "sources":["fp-old","fp-new"],
	  "credentials":[{"kind":"order","from_page":0,"to_page":1}]
	}`))
	if sol.Error != "" {
		t.Fatal(sol.Error)
	}
	// Careful: from_page/to_page are original indices; page 0 is the epoch-1
	// copy after the canonical sort (same span, lower epoch sorts first).
	assertBytes(t, sol, map[int]string{0: "public", 50: "public", 99: "public"})
	assertIntervals(t, "lost_public_proof", sol.Lost, []Interval{{0, 100}})
}

// ---------------------------------------------------------------------------
// There is no loss when the newest copy is the only source of the label and
// no order credential pins it: contested bytes were never public to begin with.
// ---------------------------------------------------------------------------

func TestNoSpuriousLoss(t *testing.T) {
	sol := Analyze(mustLoad(t, `{
	  "names":  ["A","A"],
	  "pages":  [[0,50],[0,100]],
	  "epochs": [1,2],
	  "labels": ["restricted","public"],
	  "sources":["fp-old","fp-new"]
	}`))
	if sol.Error != "" {
		t.Fatal(sol.Error)
	}
	// [50,100) is public (old copy does not reach it); a retraction of the new
	// copy leaves [50,100) uncovered -> it does lose proof there.
	// [0,50) was contested to begin with, so it is not counted as lost.
	for _, iv := range sol.Lost {
		if iv.Start < 50 && iv.End > 0 {
			t.Errorf("contested bytes [0,50) wrongly reported as lost: %v", iv)
		}
	}
	// The public-only tail [50,100) legitimately loses proof on retraction.
	if got := fmt.Sprint(sol.Lost); !strings.Contains(got, "{50 100}") {
		t.Errorf("expected [50,100) to lose public proof, got %v", sol.Lost)
	}
}

// ---------------------------------------------------------------------------
// Huge, sparse coordinates: no byte is materialised and intervals stay exact.
// ---------------------------------------------------------------------------

func TestLargeSparse(t *testing.T) {
	const base = 1 << 42
	js := fmt.Sprintf(`{
	  "names":  ["p","q"],
	  "pages":  [[%d,%d],[%d,%d]],
	  "epochs": [1,1],
	  "labels": ["public","restricted"],
	  "sources":["fp-p","fp-q"],
	  "gaps":   [[%d,%d]]
	}`,
		base, base+1000000,
		base+500, base+2000000,
		base+1000, base+1001,
	)
	start := time.Now()
	sol := Analyze(mustLoad(t, js))
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("analysis too slow on sparse input: %v", d)
	}
	if sol.Error != "" {
		t.Fatal(sol.Error)
	}
	// Universe spans to base+2000000.
	if len(sol.Universe) != 1 || sol.Universe[0] != (Interval{base, base + 2000000}) {
		t.Fatalf("universe=%v", sol.Universe)
	}
	if got := coverAt(sol, base+10); got != "public" {
		t.Errorf("byte %d: got %s want public", base+10, got)
	}
	if got := coverAt(sol, base+600); got != "retain" {
		t.Errorf("byte %d: got %s want retain", base+600, got)
	}
	// The global gap [base+1000, base+1001) is unprovable.
	if got := coverAt(sol, base+1000); got != "unprovable" {
		t.Errorf("gap byte %d: got %s want unprovable", base+1000, got)
	}
}

// ---------------------------------------------------------------------------
// Large-input delayed retraction: a single retraction removes public proof
// only over the interval the withdrawn newest copy uniquely covered.
// ---------------------------------------------------------------------------

func TestLargeDelayedRetractionDelta(t *testing.T) {
	const base = 1 << 40
	// Page "A" has two versions over a huge sparse span:
	//   epoch 1 restricted over [base, base+2_000_000)
	//   epoch 2 public     over [base, base+1_000_000)
	// An order credential pins the public copy last over the overlap, so under
	// the base family [base, base+1_000_000) is guaranteed public. The newest
	// copy uniquely covers nothing extra beyond the old copy, but a delayed
	// retraction withdraws the newer epoch, leaving it guarded by the restricted
	// old copy -> the overlap loses public proof. Plus, the old copy uniquely
	// covers [base+1_000_000, base+2_000_000), which was never public.
	js := fmt.Sprintf(`{
	  "names":  ["A","A"],
	  "pages":  [[%d,%d],[%d,%d]],
	  "epochs": [2,1],
	  "labels": ["public","restricted"],
	  "sources":["fp-new","fp-old"],
	  "credentials":[{"kind":"order","from_page":1,"to_page":0}]
	}`,
		base, base+1000000,
		base, base+2000000,
	)
	start := time.Now()
	sol := Analyze(mustLoad(t, js))
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("large analysis too slow: %v", d)
	}
	if sol.Error != "" {
		t.Fatal(sol.Error)
	}
	if got := coverAt(sol, base+10); got != "public" {
		t.Errorf("overlap byte should be public in base family, got %s", got)
	}
	// The delayed retraction must revoke exactly the guaranteed-public overlap.
	assertIntervals(t, "lost_public_proof", sol.Lost, []Interval{{base, base + 1000000}})
	// Old-only tail was never public and must not appear as lost.
	for _, iv := range sol.Lost {
		if iv.End > base+1000000 {
			t.Errorf("old-only tail wrongly reported lost: %v", iv)
		}
	}
}

// ---------------------------------------------------------------------------
// Determinism: the same corpus analyses identically across runs.
// ---------------------------------------------------------------------------

func TestDeterministic(t *testing.T) {
	js := `{
	  "names":["A","A","B"],
	  "pages":[[0,10],[0,6],[4,12]],
	  "epochs":[1,2,1],
	  "labels":["restricted","public","public"],
	  "sources":["a","b","c"]
	}`
	first := Analyze(mustLoad(t, js))
	for i := 0; i < 20; i++ {
		again := Analyze(mustLoad(t, js))
		if fmt.Sprint(first.Classified) != fmt.Sprint(again.Classified) {
			t.Fatalf("classification not deterministic on run %d", i)
		}
		if fmt.Sprint(first.Witnesses) != fmt.Sprint(again.Witnesses) {
			t.Fatalf("witnesses not deterministic on run %d", i)
		}
	}
}

// ---------------------------------------------------------------------------
// Input contract errors are reported, not panicked on.
// ---------------------------------------------------------------------------

func TestContractErrors(t *testing.T) {
	cases := map[string]string{
		"inverted region": `{"pages":[[5,2]],"epochs":[1],"labels":["public"],"sources":["x"]}`,
		"gap outside":     `{"pages":[[0,4]],"epochs":[1],"labels":["public"],"sources":["x"],"page_gaps":[[[3,9]]]}`,
		"cycle": `{"pages":[[0,4],[4,8]],"epochs":[1,1],"labels":["public","public"],
		           "sources":["a","b"],"credentials":[
		             {"kind":"order","from_page":0,"to_page":1},
		             {"kind":"order","from_page":1,"to_page":0}]}`,
		"unknown endpoint": `{"pages":[[0,4]],"epochs":[1],"labels":["public"],"sources":["x"],
		           "credentials":[{"kind":"order","from":"nope","to_page":0}]}`,
	}
	for name, js := range cases {
		sol := Analyze(mustLoad(t, js))
		if sol.Error == "" {
			t.Errorf("%s: expected contract error, got none", name)
		}
	}
}

// ---------------------------------------------------------------------------
// Byte-exact brute force cross-check on a tiny corpus.
// ---------------------------------------------------------------------------

// bruteForce enumerates every withdrawal option and every linear order for a
// tiny corpus and decides each byte directly, independent of the interval
// engine. It is the oracle the small model is checked against.
func bruteForce(t *testing.T, in Input) map[int]string {
	t.Helper()
	n := len(in.Pages)
	// Universe bytes (assume small).
	maxB := 0
	for _, p := range in.Pages {
		if p.Region.End > maxB {
			maxB = p.Region.End
		}
	}
	holes := normalize(in.GlobalHoles)
	role := func(p, b int) bool {
		pg := in.Pages[p]
		if !(pg.Region.Start <= b && b < pg.Region.End) {
			return false
		}
		if iset(normalize(pg.Gaps)).contains(b) {
			return false
		}
		return !iset(holes).contains(b)
	}
	// All permutations of pages (n tiny).
	var perms [][]int
	var gen func(cur []int, used []bool)
	gen = func(cur []int, used []bool) {
		if len(cur) == n {
			perms = append(perms, append([]int(nil), cur...))
			return
		}
		for i := 0; i < n; i++ {
			if !used[i] {
				used[i] = true
				gen(append(cur, i), used)
				used[i] = false
			}
		}
	}
	gen(nil, make([]bool, n))

	// Withdrawal options: product over names of allowedWithdrawals.
	r := &run{in: in}
	r.hard = map[int]bool{}
	wdOpts := []map[int]bool{{}}
	for _, members := range r.byName() {
		var next []map[int]bool
		for _, base := range wdOpts {
			for _, D := range r.allowedWithdrawals(members, false) {
				next = append(next, cloneWith(base, D))
			}
		}
		wdOpts = next
	}

	pubOK := func(b int, wd map[int]bool) bool { return false } // unused
	_ = pubOK

	// For each byte decide public-everywhere / restricted-everywhere.
	var out = map[int]string{}
	for b := 0; b < maxB; b++ {
		coveredAny := false
		allPublic, allRestricted := true, true
		for _, wd := range wdOpts {
			for _, order := range perms {
				gov := map[string]int{}
				for _, v := range order {
					if wd[v] || !role(v, b) {
						continue
					}
					gov[in.Pages[v].Name] = v
				}
				if len(gov) == 0 {
					allPublic = false
					allRestricted = false
					continue
				}
				coveredAny = true
				pub := true
				sec := false
				for _, g := range gov {
					pg := in.Pages[g]
					if !(pg.Label == "public" && pg.Source != "") {
						pub = false
					}
					if pg.Label != "public" {
						sec = true
					}
				}
				if !pub {
					allPublic = false
				}
				if !sec {
					allRestricted = false
				}
			}
		}
		switch {
		case !coveredAny:
			if inRegion(in, b) {
				out[b] = "unprovable" // in U (inside some region) but uncovered
			} else {
				out[b] = "outside"
			}
		case allPublic:
			out[b] = "public"
		case allRestricted:
			out[b] = "retain"
		default:
			out[b] = "unprovable"
		}
	}
	return out
}

func inRegion(in Input, b int) bool {
	for _, p := range in.Pages {
		if p.Region.Start <= b && b < p.Region.End {
			return true
		}
	}
	return false
}

func TestBruteForceAgrees(t *testing.T) {
	corpora := []string{
		// cross-page + same-name mix
		`{"names":["A","A","B"],"pages":[[0,4],[0,6],[2,8]],
		  "epochs":[1,2,1],"labels":["restricted","public","public"],
		  "sources":["a","b","c"]}`,
		// equal-epoch duplicate
		`{"names":["A","A"],"pages":[[0,4],[0,4]],
		  "epochs":[2,2],"labels":["public","restricted"],
		  "sources":["a","b"]}`,
		// missing source
		`{"names":["A","B"],"pages":[[0,4],[2,6]],
		  "epochs":[1,1],"labels":["public","public"],
		  "sources":["","b"]}`,
		// three-way overlap with a hole
		`{"names":["A","B"],"pages":[[0,6],[3,9]],
		  "epochs":[1,1],"labels":["public","restricted"],
		  "sources":["a","b"],"gaps":[[4,5]]}`,
	}
	for i, js := range corpora {
		in := mustLoad(t, js)
		sol := Analyze(in)
		if sol.Error != "" {
			t.Fatalf("case %d: %s", i, sol.Error)
		}
		want := bruteForce(t, in)
		for b, w := range want {
			if got := coverAt(sol, b); got != w {
				t.Errorf("case %d byte %d: engine=%s oracle=%s\nclassified=%v",
					i, b, got, w, sol.Classified)
			}
		}
	}
}
