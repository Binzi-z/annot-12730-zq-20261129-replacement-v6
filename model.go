package fixture

// Input model for the offline declassification verifier.
//
// The verifier works only on synthetic metadata ("abstract dump"): page
// intervals, snapshot epochs, in-page gaps, type labels, independent source
// fingerprints and read-order credentials. It never opens page payloads. The
// only positional evidence it uses is the half-open byte interval a page
// claims and the holes carved out of it; placeholder bytes that the corpus may
// carry are ignored by the analysis.
//
// All byte ranges are half-open [start, end). The reported universe is the
// union of every page region; bytes outside it are never discussed. Pages may
// be very large and sparse; nothing is materialised besides interval endpoints.

import (
	"encoding/json"
	"fmt"
	"sort"
)

// Interval is a half-open byte range [Start, End).
type Interval struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// Page is one abstract-page claim. A same-name claim that reappears with a
// different epoch is a candidate re-use (rewrite or revocation).
type Page struct {
	Index  int        // position after canonical sort
	Orig   int        // original position in the input
	Name   string     // page number ("同名页号")
	Epoch  int        // snapshot generation ("快照代")
	Region Interval   // byte interval the page claims
	Gaps   []Interval // holes specific to this page ("页内缺口")
	Label  string     // type label ("类型标签")
	Source string     // independent source fingerprint ("独立来源指纹")
}

// Credential is an evidence item connecting two pages.
//   - "order": a must be read before b in every compatible read order.
//   - "revoked": page b is withdrawn outright.
//   - "source"/"independent": an independent proof that a and b share an
//     origin; recorded for provenance, it does not weaken any verdict.
type Credential struct {
	Kind        string
	From, To    string
	FromPage    int
	ToPage      int
	HaveFromPag bool
	HaveToPage  bool
	Reason      string
}

// Input is the whole synthetic corpus.
type Input struct {
	Pages []Page
	// GlobalHoles are holes carved out of the whole dump: no page publishes
	// these bytes (the public fixture's "gaps" list).
	GlobalHoles []Interval
	// Credentials may be empty; with no read-order constraints the verifier
	// still considers every linear order a compatible explanation.
	Credentials []Credential
}

// ---------------------------------------------------------------------------
// JSON loading
// ---------------------------------------------------------------------------

type rawInput struct {
	Pages    [][]interface{} `json:"pages"`
	Epochs   []interface{}   `json:"epochs"`
	Gaps     [][]int         `json:"gaps"`
	PageGaps [][][]int       `json:"page_gaps"`
	Labels   []string        `json:"labels"`
	Sources  []string        `json:"sources"`
	Names    []string        `json:"names"`
	Creds    []rawCredential `json:"credentials"`
}

type rawCredential struct {
	Kind     string `json:"kind"`
	From     string `json:"from"`
	To       string `json:"to"`
	FromPage *int   `json:"from_page"`
	ToPage   *int   `json:"to_page"`
	Reason   string `json:"reason"`
}

// LoadInput parses the synthetic JSON. Structural problems are surfaced by
// Analyze as contract errors; loading itself only reports malformed JSON.
func LoadInput(raw []byte) (Input, error) {
	var r rawInput
	if err := json.Unmarshal(raw, &r); err != nil {
		return Input{}, err
	}
	in := Input{}
	for i := range r.Pages {
		p := Page{Orig: i}
		p.Name = fmt.Sprintf("page%d", i)
		if i < len(r.Names) && r.Names[i] != "" {
			p.Name = r.Names[i]
		}
		if i < len(r.Epochs) {
			p.Epoch = toInt(r.Epochs[i])
		}
		if i < len(r.Labels) {
			p.Label = r.Labels[i]
		}
		// An explicitly empty entry in "sources" means the source is missing;
		// only a truly absent array entry falls back to a synthetic fingerprint.
		if i < len(r.Sources) {
			p.Source = r.Sources[i]
		} else {
			p.Source = fmt.Sprintf("src%d", i)
		}
		if len(r.Pages[i]) == 2 {
			p.Region = Interval{toInt(r.Pages[i][0]), toInt(r.Pages[i][1])}
		}
		if i < len(r.PageGaps) {
			for _, g := range r.PageGaps[i] {
				if len(g) == 2 {
					p.Gaps = append(p.Gaps, Interval{g[0], g[1]})
				}
			}
		}
		in.Pages = append(in.Pages, p)
	}
	for _, g := range r.Gaps {
		if len(g) == 2 {
			in.GlobalHoles = append(in.GlobalHoles, Interval{g[0], g[1]})
		}
	}
	for _, rc := range r.Creds {
		c := Credential{Kind: rc.Kind, From: rc.From, To: rc.To, Reason: rc.Reason}
		if rc.FromPage != nil {
			c.FromPage, c.HaveFromPag = *rc.FromPage, true
			c.From = ""
		}
		if rc.ToPage != nil {
			c.ToPage, c.HaveToPage = *rc.ToPage, true
			c.To = ""
		}
		in.Credentials = append(in.Credentials, c)
	}
	in.sortPages()
	return in, nil
}

func toInt(v interface{}) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case json.Number:
		n, _ := t.Int64()
		return int(n)
	case int:
		return t
	case string:
		var n int
		fmt.Sscanf(t, "%d", &n)
		return n
	}
	return 0
}

// sortPages gives a canonical order so output is deterministic and so page
// index and reading order are independent coordinates.
func (in *Input) sortPages() {
	sort.SliceStable(in.Pages, func(i, j int) bool {
		a, b := in.Pages[i], in.Pages[j]
		if a.Region.Start != b.Region.Start {
			return a.Region.Start < b.Region.Start
		}
		if a.Region.End != b.Region.End {
			return a.Region.End < b.Region.End
		}
		if a.Epoch != b.Epoch {
			return a.Epoch < b.Epoch
		}
		return a.Orig < b.Orig
	})
	remap := make([]int, len(in.Pages))
	for newIdx := range in.Pages {
		remap[in.Pages[newIdx].Orig] = newIdx
		in.Pages[newIdx].Index = newIdx
	}
	for i := range in.Credentials {
		c := &in.Credentials[i]
		if c.HaveFromPag && c.FromPage >= 0 && c.FromPage < len(remap) {
			c.FromPage = remap[c.FromPage]
		}
		if c.HaveToPage && c.ToPage >= 0 && c.ToPage < len(remap) {
			c.ToPage = remap[c.ToPage]
		}
	}
}

// endpoint returns the page index addressed by a credential endpoint, or -1.
func (in *Input) endpoint(name string, page int, havePage bool) int {
	if havePage {
		if page >= 0 && page < len(in.Pages) {
			return page
		}
		return -1
	}
	for i := range in.Pages {
		if in.Pages[i].Name == name {
			return i
		}
	}
	return -1
}
