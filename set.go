package fixture

import "sort"

// iset is a set of half-open byte intervals held as a sorted, disjoint,
// non-adjacent list of "live" (covered) spans. Its complement is implicit and
// may be huge; operations are sweep-based and never materialise bytes.
type iset []Interval

func normalize(list []Interval) []Interval {
	if len(list) == 0 {
		return nil
	}
	s := make([]Interval, len(list))
	copy(s, list)
	sort.Slice(s, func(i, j int) bool {
		if s[i].Start != s[j].Start {
			return s[i].Start < s[j].Start
		}
		return s[i].End < s[j].End
	})
	out := make([]Interval, 0, len(s))
	for _, iv := range s {
		if iv.End <= iv.Start {
			continue
		}
		if len(out) == 0 || iv.Start > out[len(out)-1].End {
			out = append(out, iv)
		} else if iv.End > out[len(out)-1].End {
			out[len(out)-1].End = iv.End
		}
	}
	return out
}

func (s iset) contains(p int) bool {
	for _, iv := range s {
		if p < iv.Start {
			return false
		}
		if p < iv.End {
			return true
		}
	}
	return false
}

func (s iset) union(other iset) iset {
	all := make([]Interval, 0, len(s)+len(other))
	all = append(all, s...)
	all = append(all, other...)
	return normalize(all)
}

// intersect returns s ∩ t.
func (s iset) intersect(t iset) iset {
	var out []Interval
	i, j := 0, 0
	for i < len(s) && j < len(t) {
		lo := max(s[i].Start, t[j].Start)
		hi := min(s[i].End, t[j].End)
		if lo < hi {
			out = append(out, Interval{lo, hi})
		}
		if s[i].End < t[j].End {
			i++
		} else {
			j++
		}
	}
	return out
}

// diff returns s \ t.
func (s iset) diff(t iset) iset {
	var out []Interval
	j := 0
	for _, iv := range s {
		cur := iv.Start
		for j < len(t) && t[j].End <= cur {
			j++
		}
		for k := j; k < len(t) && t[k].Start < iv.End; k++ {
			if t[k].Start > cur {
				if e := min(t[k].Start, iv.End); e > cur {
					out = append(out, Interval{cur, e})
				}
			}
			if t[k].End > cur {
				cur = t[k].End
			}
			if cur >= iv.End {
				break
			}
		}
		if cur < iv.End {
			out = append(out, Interval{cur, iv.End})
		}
	}
	return out
}

// equal reports set equality.
func (s iset) equal(t iset) bool {
	if len(s) != len(t) {
		return false
	}
	for i := range s {
		if s[i] != t[i] {
			return false
		}
	}
	return true
}

func (s iset) empty() bool { return len(s) == 0 }

func (s iset) total() int {
	n := 0
	for _, iv := range s {
		n += iv.End - iv.Start
	}
	return n
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
