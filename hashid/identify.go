package hashid

import (
	"sort"
	"strings"
)

// Confidence grades a guess.
type Confidence string

const (
	// High: a prefix or layout specific to the algorithm matched.
	High Confidence = "high"
	// Medium: best guess among several algorithms that share the same length.
	Medium Confidence = "medium"
	// Low: possible, but a more common algorithm shares the shape.
	Low Confidence = "low"
)

// Candidate is one ranked guess for an input.
type Candidate struct {
	Rank       int        `json:"rank"`
	Name       string     `json:"name"`
	Hashcat    int        `json:"hashcat_mode"`
	John       string     `json:"john_format,omitempty"`
	Confidence Confidence `json:"confidence"`
	Note       string     `json:"note,omitempty"`
}

// Identify returns the ranked guesses for one hash string. Surrounding
// whitespace is ignored. An empty slice means nothing in the table matched.
//
// Ranking: structural matches come first (their order in the table does not
// matter because their patterns do not overlap), then shape matches by
// descending Prior. Ties keep table order, so results are deterministic.
func Identify(input string) []Candidate {
	s := strings.TrimSpace(input)
	if s == "" {
		return []Candidate{}
	}
	var hits []Algorithm
	for _, a := range table {
		if a.re.MatchString(s) {
			hits = append(hits, a)
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Kind != hits[j].Kind {
			return hits[i].Kind < hits[j].Kind
		}
		return hits[i].Prior > hits[j].Prior
	})
	out := make([]Candidate, 0, len(hits))
	for i, a := range hits {
		conf := Low
		switch {
		case a.Kind == Structural:
			conf = High
		case i == 0:
			conf = Medium
		}
		out = append(out, Candidate{
			Rank: i + 1, Name: a.Name, Hashcat: a.Hashcat, John: a.John,
			Confidence: conf, Note: a.Note,
		})
	}
	return out
}
