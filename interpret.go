package fixture

// Analysis engine for the offline declassification verifier.
//
// Semantics (documented so every verdict can be audited byte by byte):
//
//	U = union of the page region spans. Verdicts are reported on U only.
//
//	A page covers byte b iff b lies in its region, outside its own gaps and
//	outside the dump-wide holes. A covering page is active in an explanation
//	unless it is withdrawn.
//
//	The compatible recovery explanations are the product, over page *names*,
//	of a small withdrawal family, crossed with every linear read order that
//	extends the "order" credentials:
//
//	  - Hard "revoked" pages are withdrawn in every explanation.
//	  - For a name with several versions (snapshot epochs), a compatible
//	    explanation may treat the older copies as the retracted old copies
//	    revealed by the second replay log ("第二套重放日志表明其中一页是已经
//	    撤回的旧副本"). Allowed withdrawal sets, per name:
//	      base family:  {} , the strictly-older versions, and - when two or
//	                    more copies share the newest epoch (the damaged index
//	                    pointing two same-name pages at one digest version) -
//	                    exactly one of those newest copies.
//	      extended:     additionally the whole newest version, modelling one
//	                    delayed retraction of the effective copy.
//
//	Governance is per byte and per name:
//	  - The last-read active covering page of a name governs the byte. Read
//	    order is the sole tie-break: a higher epoch never wins automatically,
//	    because the retracted old copy may be the effective one. This is
//	    exactly "旧页部分共享的位置不能自动继承新标签": shared bytes only take
//	    the newer label when a credential forces the older copy to be read
//	    first.
//	  - A name publishes a byte only if its governing page is labelled
//	    "public" AND carries an independent source fingerprint. A missing
//	    source ("缺一项来源") can never prove publication.
//	  - When several names cover a byte, every name must publish it, or the
//	    byte is not publishable (conservative cross-page splice, "跨页拼合").
//
//	Across every compatible explanation the three buckets partition U:
//	  public      - publishable in every explanation: the maximal fragment
//	                that may be declassified.
//	  must retain - a non-public label governs in every explanation: provably
//	                secret, so it must be kept.
//	  unprovable  - everything else: contested, unsourced, or uncovered.
//
// The analysis is a sparse sweep over elementary cells delimited by region, gap
// and hole endpoints; no byte is materialised, so large sparse pages cost
// O(k log k) in the number of endpoints.

import (
	"fmt"
	"sort"
)

// Verdict classifies a run of bytes across all compatible explanations.
type Verdict uint8

const (
	// VerdictPublic: publishable in every explanation.
	VerdictPublic Verdict = iota
	// VerdictRetain: provably secret (non-public label) in every explanation.
	VerdictRetain
	// VerdictUnprovable: contested, unsourced or uncovered.
	VerdictUnprovable
)

func (v Verdict) String() string {
	switch v {
	case VerdictPublic:
		return "public"
	case VerdictRetain:
		return "retain"
	default:
		return "unprovable"
	}
}

// MarshalJSON renders a verdict as its readable name.
func (v Verdict) MarshalJSON() ([]byte, error) {
	return []byte(`"` + v.String() + `"`), nil
}

// IntervalVerdict is a classified half-open run on the universe.
type IntervalVerdict struct {
	Interval
	Verdict Verdict `json:"verdict"`
}

// ReplayStep records one page's role for a witness interval, in read order.
type ReplayStep struct {
	Page    int    `json:"page"`
	Name    string `json:"name"`
	Epoch   int    `json:"epoch"`
	Label   string `json:"label"`
	Sourced bool   `json:"sourced"`
	Byte    int    `json:"byte"`
	Role    string `json:"role"` // cover | gap | hole | outside | withdrawn
}

// DivergenceWitness is one compatible explanation, self-contained enough to be
// replayed on its own. Replay recomputes the verdict from the recorded Order
// and Steps only.
type DivergenceWitness struct {
	Hypothesis string       `json:"hypothesis"`
	Withdrawn  []int        `json:"withdrawn"`
	Order      []int        `json:"order"`
	Interval   Interval     `json:"interval"`
	Exposed    bool         `json:"exposed"`
	Signature  string       `json:"signature"`
	Steps      []ReplayStep `json:"steps"`
}

// Solution is the complete verifier output.
type Solution struct {
	Names   []string   `json:"names"`
	Epochs  []int      `json:"epochs"`
	Labels  []string   `json:"labels"`
	Sources []string   `json:"sources"`
	Regions []Interval `json:"regions"`

	Universe   []Interval `json:"universe"`
	Gaps       []Interval `json:"gaps_union"`
	PublicAll  []Interval `json:"public_all"`
	MustRetain []Interval `json:"must_retain"`
	Unprovable []Interval `json:"unprovable"`
	// PublicSomewhere is an auxiliary upper bound: bytes some per-name reading
	// could publish. Cross-name order conflicts can make the true joint best
	// case slightly smaller; the required buckets above do not depend on it.
	PublicSomewhere []Interval        `json:"public_somewhere"`
	Classified      []IntervalVerdict `json:"classified"`

	Witnesses []DivergenceWitness `json:"witnesses"`

	// Delayed-retraction cross-check: intervals guaranteed public under the
	// base family that lose that guarantee once one delayed retraction (the
	// extended family) is admitted.
	Lost      []Interval        `json:"lost_public_proof"`
	LostClass []IntervalVerdict `json:"lost_classified"`

	Hypotheses []string `json:"hypotheses"`
	Error      string   `json:"error,omitempty"`
}

// Analyze is the pure entry point; it never touches the filesystem.
func Analyze(in Input) Solution {
	n := len(in.Pages)
	sol := Solution{
		Names:   make([]string, n),
		Epochs:  make([]int, n),
		Labels:  make([]string, n),
		Sources: make([]string, n),
		Regions: make([]Interval, n),
	}
	for i, p := range in.Pages {
		sol.Names[i] = p.Name
		sol.Epochs[i] = p.Epoch
		sol.Labels[i] = p.Label
		sol.Sources[i] = p.Source
		sol.Regions[i] = p.Region
	}
	r := &run{in: in, sol: &sol}
	r.validate()
	if sol.Error != "" {
		return sol
	}
	r.setup()
	if sol.Error != "" {
		return sol
	}
	r.compute()
	return sol
}

type run struct {
	in       Input
	sol      *Solution
	reach    [][]bool
	hard     map[int]bool
	normGaps [][]Interval
	holes    iset
}

// ---------------------------------------------------------------------------
// Validation and setup
// ---------------------------------------------------------------------------

func (r *run) validate() {
	if len(r.in.Pages) == 0 {
		r.sol.Error = "no pages"
		return
	}
	var msgs []string
	for _, p := range r.in.Pages {
		if p.Region.End <= p.Region.Start {
			msgs = append(msgs, fmt.Sprintf("page %d (%s): empty or inverted region [%d,%d)", p.Index, p.Name, p.Region.Start, p.Region.End))
		}
		for _, g := range p.Gaps {
			if g.Start < p.Region.Start || g.End > p.Region.End || g.End <= g.Start {
				msgs = append(msgs, fmt.Sprintf("page %d (%s): gap [%d,%d) outside region", p.Index, p.Name, g.Start, g.End))
			}
		}
	}
	for _, c := range r.in.Credentials {
		switch c.Kind {
		case "order", "revoked", "source", "independent":
		default:
			msgs = append(msgs, fmt.Sprintf("credential kind %q unknown", c.Kind))
			continue
		}
		if r.in.endpoint(c.From, c.FromPage, c.HaveFromPag) < 0 {
			msgs = append(msgs, fmt.Sprintf("credential %s: unknown 'from' %q", c.Kind, c.From))
		}
		if r.in.endpoint(c.To, c.ToPage, c.HaveToPage) < 0 {
			msgs = append(msgs, fmt.Sprintf("credential %s: unknown 'to' %q", c.Kind, c.To))
		}
	}
	if len(msgs) > 0 {
		r.sol.Error = joinMessages(msgs)
	}
}

func (r *run) setup() {
	n := len(r.in.Pages)
	r.normGaps = make([][]Interval, n)
	for i := range r.in.Pages {
		r.normGaps[i] = normalize(r.in.Pages[i].Gaps)
	}
	r.holes = normalize(r.in.GlobalHoles)

	adj := make([][]int, n)
	r.hard = map[int]bool{}
	for _, c := range r.in.Credentials {
		a := r.in.endpoint(c.From, c.FromPage, c.HaveFromPag)
		b := r.in.endpoint(c.To, c.ToPage, c.HaveToPage)
		switch c.Kind {
		case "order":
			if a >= 0 && b >= 0 && a != b {
				adj[a] = append(adj[a], b)
			}
		case "revoked":
			if b >= 0 {
				r.hard[b] = true
			}
		}
	}
	r.reach = transitiveClosure(n, adj)
	for i := 0; i < n; i++ {
		if r.reach[i][i] {
			r.sol.Error = "read-order credentials form a cycle: no compatible recovery explanation"
			return
		}
	}
}

func transitiveClosure(n int, adj [][]int) [][]bool {
	reach := make([][]bool, n)
	for i := range reach {
		reach[i] = make([]bool, n)
	}
	for src := 0; src < n; src++ {
		stack := append([]int(nil), adj[src]...)
		for len(stack) > 0 {
			v := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if reach[src][v] {
				continue
			}
			reach[src][v] = true
			stack = append(stack, adj[v]...)
		}
	}
	return reach
}

// ---------------------------------------------------------------------------
// Geometry and coverage
// ---------------------------------------------------------------------------

func (r *run) endpoints() []int {
	seen := map[int]bool{}
	var pts []int
	add := func(v int) {
		if !seen[v] {
			seen[v] = true
			pts = append(pts, v)
		}
	}
	for _, p := range r.in.Pages {
		add(p.Region.Start)
		add(p.Region.End)
		for _, g := range p.Gaps {
			add(g.Start)
			add(g.End)
		}
	}
	for _, g := range r.in.GlobalHoles {
		add(g.Start)
		add(g.End)
	}
	sort.Ints(pts)
	return pts
}

func (r *run) cells() []Interval {
	pts := r.endpoints()
	out := make([]Interval, 0, len(pts))
	for i := 0; i+1 < len(pts); i++ {
		if pts[i] < pts[i+1] {
			out = append(out, Interval{pts[i], pts[i+1]})
		}
	}
	return out
}

// role returns why page p does or does not cover byte b.
func (r *run) role(p int, b int, withdrawn map[int]bool) string {
	if withdrawn[p] {
		return "withdrawn"
	}
	pg := r.in.Pages[p]
	if r.holes.contains(b) {
		if pg.Region.Start <= b && b < pg.Region.End {
			return "hole"
		}
		return "outside"
	}
	if !(pg.Region.Start <= b && b < pg.Region.End) {
		return "outside"
	}
	if iset(r.normGaps[p]).contains(b) {
		return "gap"
	}
	return "cover"
}

func (r *run) covers(p int, b int) bool { return r.role(p, b, nil) == "cover" }

func (r *run) sourced(p int) bool { return r.in.Pages[p].Source != "" }

// publishable: a governing page may be published only with a public label and
// an independent source.
func (r *run) publishable(p int) bool {
	return r.in.Pages[p].Label == "public" && r.sourced(p)
}

func (r *run) nonPublicLabel(p int) bool { return r.in.Pages[p].Label != "public" }

// ---------------------------------------------------------------------------
// Per-name withdrawal family
// ---------------------------------------------------------------------------

func (r *run) byName() map[string][]int {
	m := map[string][]int{}
	for i := range r.in.Pages {
		m[r.in.Pages[i].Name] = append(m[r.in.Pages[i].Name], i)
	}
	return m
}

func (r *run) maxEpoch(idxs []int) int {
	m := r.in.Pages[idxs[0]].Epoch
	for _, i := range idxs[1:] {
		if r.in.Pages[i].Epoch > m {
			m = r.in.Pages[i].Epoch
		}
	}
	return m
}

// allowedWithdrawals enumerates the withdrawal sets (over non-hard pages of a
// single name) that a compatible explanation may assume.
func (r *run) allowedWithdrawals(members []int, extended bool) []map[int]bool {
	var active []int
	for _, p := range members {
		if !r.hard[p] {
			active = append(active, p)
		}
	}
	if len(active) == 0 {
		return []map[int]bool{{}}
	}
	maxE := r.maxEpoch(active)
	var older, newest []int
	for _, p := range active {
		if r.in.Pages[p].Epoch < maxE {
			older = append(older, p)
		} else {
			newest = append(newest, p)
		}
	}
	var opts []map[int]bool
	opts = append(opts, map[int]bool{})
	if len(older) > 0 {
		base := setOf(older)
		opts = append(opts, base)
		if len(newest) >= 2 {
			for _, m := range newest {
				o := setOf(older)
				o[m] = true
				opts = append(opts, o)
			}
		}
	} else if len(newest) >= 2 {
		// damaged index: two same-name pages at one digest version; either one
		// may be the retracted old copy.
		for _, m := range newest {
			opts = append(opts, map[int]bool{m: true})
		}
	}
	if extended && len(active) >= 2 {
		opts = append(opts, setOf(newest)) // one delayed retraction of the newest version
	}
	return dedupeSets(opts)
}

func setOf(xs []int) map[int]bool {
	m := make(map[int]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

func dedupeSets(sets []map[int]bool) []map[int]bool {
	seen := map[string]bool{}
	var out []map[int]bool
	for _, s := range sets {
		key := fmt.Sprint(sortedKeys(s))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, s)
	}
	return out
}

func sortedKeys(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k, v := range m {
		if v {
			out = append(out, k)
		}
	}
	sort.Ints(out)
	return out
}

func cloneWith(base map[int]bool, extra map[int]bool) map[int]bool {
	out := make(map[int]bool, len(base)+len(extra))
	for k := range base {
		out[k] = true
	}
	for k := range extra {
		out[k] = true
	}
	return out
}

// ---------------------------------------------------------------------------
// Group evaluation for one cell
// ---------------------------------------------------------------------------

// groupMembers returns the covering, non-hard page indices of one name, or nil
// if no page of that name can cover the cell.
func (r *run) groupMembers(c Interval, name string) []int {
	var out []int
	for i := range r.in.Pages {
		if r.in.Pages[i].Name != name || r.hard[i] {
			continue
		}
		if r.covers(i, c.Start) {
			out = append(out, i)
		}
	}
	return out
}

// sinksOf returns the members that can be last-read under some linear extension:
// those with no forced successor inside the set.
func (r *run) sinksOf(C []int) []int {
	var out []int
	for _, x := range C {
		sink := true
		for _, y := range C {
			if x != y && r.reach[x][y] {
				sink = false
				break
			}
		}
		if sink {
			out = append(out, x)
		}
	}
	return out
}

// groupEval reports, over the name's withdrawal family:
//
//	needPub    - the name publishes the cell in every explanation
//	alwaysSec  - a non-public label governs the cell in every explanation
//	possible   - the name can publish the cell in some explanation
func (r *run) groupEval(c Interval, members []int, extended bool) (needPub, alwaysSec, possible bool) {
	cov := r.groupMembers(c, r.in.Pages[members[0]].Name)
	if len(cov) == 0 {
		return false, false, false
	}
	needPub, alwaysSec = true, true
	for _, D := range r.allowedWithdrawals(members, extended) {
		wd := cloneWith(r.hard, D)
		var C []int
		for _, p := range cov {
			if !wd[p] {
				C = append(C, p)
			}
		}
		if len(C) == 0 {
			needPub, alwaysSec = false, false
			continue
		}
		sinks := r.sinksOf(C)
		if len(sinks) == 0 {
			needPub, alwaysSec = false, false
			continue
		}
		for _, s := range sinks {
			if r.publishable(s) {
				possible = true
			} else {
				needPub = false
			}
			if !r.nonPublicLabel(s) {
				alwaysSec = false
			}
		}
	}
	return needPub, alwaysSec, possible
}

// cellVerdict classifies one elementary cell over the whole explanation family.
// Names are iterated in sorted order for deterministic witnesses.
func (r *run) cellVerdict(c Interval, extended bool) (Verdict, bool) {
	nameSet := map[string]bool{}
	for i := range r.in.Pages {
		if !r.hard[i] && r.covers(i, c.Start) {
			nameSet[r.in.Pages[i].Name] = true
		}
	}
	if len(nameSet) == 0 {
		return VerdictUnprovable, false
	}
	names := make([]string, 0, len(nameSet))
	for n := range nameSet {
		names = append(names, n)
	}
	sort.Strings(names)
	allNames := r.byName()
	public, possible, retain := true, true, false
	for _, name := range names {
		np, as, poss := r.groupEval(c, allNames[name], extended)
		public = public && np
		possible = possible && poss
		retain = retain || as
	}
	if public {
		return VerdictPublic, possible
	}
	if retain {
		return VerdictRetain, possible
	}
	return VerdictUnprovable, possible
}

// inUniverse reports whether the cell lies inside at least one page region.
func (r *run) inUniverse(c Interval) bool {
	for i := range r.in.Pages {
		rg := r.in.Pages[i].Region
		if rg.Start <= c.Start && c.Start < rg.End {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Main computation
// ---------------------------------------------------------------------------

func (r *run) compute() {
	r.sol.Hypotheses = []string{"base", "base+delayed-retraction"}
	cells := r.cells()

	sets := map[Verdict]iset{}
	var universe, somewhere iset
	var classified []IntervalVerdict
	var pending *IntervalVerdict
	flush := func() {
		if pending != nil {
			classified = append(classified, *pending)
			pending = nil
		}
	}

	basePublic := map[Interval]bool{}
	for _, cell := range cells {
		if !r.inUniverse(cell) {
			continue // bytes outside every region are not discussed
		}
		v, possible := r.cellVerdict(cell, false)
		basePublic[cell] = v == VerdictPublic
		if v == VerdictPublic {
			sets[VerdictPublic] = sets[VerdictPublic].union(iset{cell})
		} else if v == VerdictRetain {
			sets[VerdictRetain] = sets[VerdictRetain].union(iset{cell})
		} else {
			sets[VerdictUnprovable] = sets[VerdictUnprovable].union(iset{cell})
		}
		universe = universe.union(iset{cell})
		if possible {
			somewhere = somewhere.union(iset{cell})
		}
		if pending != nil && pending.Verdict == v && pending.End == cell.Start {
			pending.End = cell.End
		} else {
			flush()
			pending = &IntervalVerdict{Interval: cell, Verdict: v}
		}
	}
	flush()

	r.sol.Universe = universe
	r.sol.Gaps = r.holes
	r.sol.PublicAll = sets[VerdictPublic]
	r.sol.MustRetain = sets[VerdictRetain]
	r.sol.Unprovable = sets[VerdictUnprovable]
	r.sol.PublicSomewhere = somewhere
	r.sol.Classified = classified

	r.buildWitnesses(cells)

	// Delayed retraction: admit the extended family and diff guaranteed public.
	lost := iset{}
	for _, cell := range cells {
		if !basePublic[cell] {
			continue
		}
		if v, _ := r.cellVerdict(cell, true); v != VerdictPublic {
			lost = lost.union(iset{cell})
		}
	}
	r.sol.Lost = lost
	for _, iv := range lost {
		r.sol.LostClass = append(r.sol.LostClass, IntervalVerdict{Interval: iv, Verdict: VerdictUnprovable})
	}
}

// ---------------------------------------------------------------------------
// Divergence witnesses
// ---------------------------------------------------------------------------

// buildWitnesses finds a contested cell (publishable in some explanation, but
// not guaranteed) and emits two compatible explanations that disagree on it.
func (r *run) buildWitnesses(cells []Interval) {
	for _, cell := range cells {
		v, possible := r.cellVerdict(cell, false)
		if !possible || v == VerdictPublic {
			continue
		}
		ex, okE := r.findExpose(cell)
		if !okE {
			continue
		}
		hi, okH := r.findHide(cell)
		if !okH || ex.Signature == hi.Signature {
			continue
		}
		r.sol.Witnesses = []DivergenceWitness{ex, hi}
		return
	}
}

type groupChoice struct {
	name  string
	delta map[int]bool
	sink  int
}

// activeNames returns the names with an active covering page for c, sorted.
func (r *run) activeNames(c Interval) []string {
	set := map[string]bool{}
	for i := range r.in.Pages {
		if !r.hard[i] && r.covers(i, c.Start) {
			set[r.in.Pages[i].Name] = true
		}
	}
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// findExpose builds an explanation that publishes the cell.
func (r *run) findExpose(c Interval) (DivergenceWitness, bool) {
	names := r.activeNames(c)
	if len(names) == 0 {
		return DivergenceWitness{}, false
	}
	var choices [][]groupChoice
	for _, name := range names {
		members := r.byName()[name]
		var opts []groupChoice
		for _, D := range r.allowedWithdrawals(members, false) {
			wd := cloneWith(r.hard, D)
			var C []int
			for _, p := range r.groupMembers(c, name) {
				if !wd[p] {
					C = append(C, p)
				}
			}
			for _, s := range r.sinksOf(C) {
				if r.publishable(s) {
					opts = append(opts, groupChoice{name: name, delta: D, sink: s})
				}
			}
		}
		if len(opts) == 0 {
			return DivergenceWitness{}, false
		}
		choices = append(choices, opts)
	}
	chosen := map[string]int{}
	var rec func(i int, wd map[int]bool) ([]int, map[int]bool, bool)
	rec = func(i int, wd map[int]bool) ([]int, map[int]bool, bool) {
		if i == len(choices) {
			order, ok := r.buildOrder(c, chosen, wd)
			if ok && r.exposedOf(c, wd, order) {
				return order, wd, true
			}
			return nil, nil, false
		}
		for _, o := range choices[i] {
			chosen[o.name] = o.sink
			if order, w, ok := rec(i+1, cloneWith(wd, o.delta)); ok {
				return order, w, true
			}
			delete(chosen, o.name)
		}
		return nil, nil, false
	}
	order, wd, ok := rec(0, cloneWith(r.hard, nil))
	if !ok {
		return DivergenceWitness{}, false
	}
	return r.makeWitness("expose", c, wd, order), true
}

// findHide builds an explanation that does not publish the cell: some name's
// governor is non-public, or the cell is uncovered.
func (r *run) findHide(c Interval) (DivergenceWitness, bool) {
	names := r.activeNames(c)
	if len(names) == 0 {
		if order, ok := r.buildOrder(c, nil, cloneWith(r.hard, nil)); ok {
			return r.makeWitness("hide", c, cloneWith(r.hard, nil), order), true
		}
		return DivergenceWitness{}, false
	}
	// Try to force a non-publishable governor of one name.
	for _, name := range names {
		members := r.byName()[name]
		for _, D := range r.allowedWithdrawals(members, false) {
			wd := cloneWith(r.hard, D)
			var C []int
			for _, p := range r.groupMembers(c, name) {
				if !wd[p] {
					C = append(C, p)
				}
			}
			for _, s := range r.sinksOf(C) {
				if r.publishable(s) {
					continue
				}
				chosen := map[string]int{name: s}
				order, ok := r.buildOrder(c, chosen, wd)
				if ok && !r.exposedOf(c, wd, order) {
					return r.makeWitness("hide", c, wd, order), true
				}
			}
		}
	}
	return DivergenceWitness{}, false
}

// buildOrder constructs a linear extension of the order credentials that also
// makes each chosen page the last-read active cover of its name for c.
func (r *run) buildOrder(c Interval, chosen map[string]int, withdrawn map[int]bool) ([]int, bool) {
	n := len(r.in.Pages)
	adj := make([][]int, n)
	indeg := make([]int, n)
	addEdge := func(a, b int) { adj[a] = append(adj[a], b); indeg[b]++ }
	seen := map[[2]int]bool{}
	for _, cr := range r.in.Credentials {
		if cr.Kind != "order" {
			continue
		}
		a := r.in.endpoint(cr.From, cr.FromPage, cr.HaveFromPag)
		b := r.in.endpoint(cr.To, cr.ToPage, cr.HaveToPage)
		if a < 0 || b < 0 || a == b || seen[[2]int{a, b}] {
			continue
		}
		seen[[2]int{a, b}] = true
		addEdge(a, b)
	}
	for name, s := range chosen {
		if withdrawn[s] {
			return nil, false
		}
		for _, p := range r.groupMembers(c, name) {
			if p == s || withdrawn[p] {
				continue
			}
			if !seen[[2]int{p, s}] {
				seen[[2]int{p, s}] = true
				addEdge(p, s)
			}
		}
	}
	ready := make([]int, 0, n)
	for i := 0; i < n; i++ {
		if indeg[i] == 0 {
			ready = append(ready, i)
		}
	}
	res := make([]int, 0, n)
	for len(ready) > 0 {
		sort.Ints(ready)
		v := ready[0]
		ready = ready[1:]
		res = append(res, v)
		for _, w := range adj[v] {
			indeg[w]--
			if indeg[w] == 0 {
				ready = append(ready, w)
			}
		}
	}
	if len(res) != n {
		return nil, false // cycle: constraints infeasible
	}
	return res, true
}

// exposedOf reports whether one concrete explanation publishes the cell.
func (r *run) exposedOf(c Interval, withdrawn map[int]bool, order []int) bool {
	return Replay(r.steps(c, withdrawn, order))
}

func (r *run) steps(c Interval, withdrawn map[int]bool, order []int) DivergenceWitness {
	var steps []ReplayStep
	for _, v := range order {
		p := r.in.Pages[v]
		steps = append(steps, ReplayStep{
			Page: v, Name: p.Name, Epoch: p.Epoch, Label: p.Label,
			Sourced: r.sourced(v), Byte: c.Start, Role: r.role(v, c.Start, withdrawn),
		})
	}
	return DivergenceWitness{Interval: c, Withdrawn: sortedKeys(withdrawn), Order: append([]int(nil), order...), Steps: steps}
}

func (r *run) makeWitness(hyp string, c Interval, withdrawn map[int]bool, order []int) DivergenceWitness {
	w := r.steps(c, withdrawn, order)
	w.Hypothesis = hyp
	w.Exposed = Replay(w)
	w.Signature = signature(w)
	return w
}

// Replay recomputes a witness's verdict from the witness alone. For each name
// that actively covers the interval, the last-read cover governs; the interval
// is exposed iff at least one name covers it and every governor is public and
// sourced. It never consults the original input.
func Replay(w DivergenceWitness) bool {
	gov := map[string]ReplayStep{}
	for _, s := range w.Steps {
		if s.Role != "cover" {
			continue
		}
		gov[s.Name] = s // later covers overwrite earlier ones = last-read
	}
	if len(gov) == 0 {
		return false
	}
	for _, s := range gov {
		if s.Label != "public" || !s.Sourced {
			return false
		}
	}
	return true
}

func signature(w DivergenceWitness) string {
	const (
		offset = 1469598103934665603
		prime  = 1099511628211
	)
	h := uint64(offset)
	mix := func(b byte) { h ^= uint64(b); h *= prime }
	for _, v := range w.Order {
		for k := 0; k < 8; k++ {
			mix(byte(v >> (8 * k)))
		}
	}
	for i := 0; i < len(w.Hypothesis); i++ {
		mix(w.Hypothesis[i])
	}
	mix(0xfe)
	for _, v := range []int{w.Interval.Start, w.Interval.End} {
		for k := 0; k < 8; k++ {
			mix(byte(v >> (8 * k)))
		}
	}
	if w.Exposed {
		mix(1)
	}
	return fmt.Sprintf("%016x", h)
}

func joinMessages(msgs []string) string {
	out := ""
	for i, m := range msgs {
		if i > 0 {
			out += "; "
		}
		out += m
	}
	return out
}
