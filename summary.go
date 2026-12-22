package main

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
)

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// maxListed caps the unrecognised lines --summary prints; the total is
// always exact.
const maxListed = 20

type group struct {
	name        string
	mode, count int
}

type unrecognised struct {
	n     int
	short string // never the whole line, so memory stays flat
}

// summarySink counts inputs by their best guess and keeps the first few lines
// that matched nothing.
type summarySink struct {
	w              io.Writer
	st             style
	groups         map[string]*group
	listed         []unrecognised
	total, unknown int
	skipped        int // lines over maxLine
}

func newSummarySink(w io.Writer, st style) *summarySink {
	return &summarySink{w: w, st: st, groups: map[string]*group{}}
}

func (s *summarySink) add(r result) error {
	s.total++
	if len(r.candidates) == 0 {
		s.unknown++
		if len(s.listed) < maxListed {
			s.listed = append(s.listed, unrecognised{r.n, shorten(r.input)})
		}
		return nil
	}
	best := r.candidates[0]
	g := s.groups[best.Name]
	if g == nil {
		g = &group{name: best.Name, mode: best.Hashcat}
		s.groups[best.Name] = g
	}
	g.count++
	return nil
}

// close prints the counts, most common first, then the unrecognised lines.
func (s *summarySink) close() error {
	var b bytes.Buffer
	groups := slices.SortedFunc(maps.Values(s.groups), func(a, b *group) int {
		return cmp.Or(cmp.Compare(b.count, a.count), cmp.Compare(a.name, b.name))
	})

	fmt.Fprintln(&b, s.st.paint(ansiDim, fmt.Sprintf("%s, %d unrecognised", plural(s.total, "line"), s.unknown)))
	if s.skipped > 0 {
		fmt.Fprintln(&b, s.st.paint(ansiBold, plural(s.skipped, "line")+" over 1 MiB skipped, not counted above"))
	}
	width := 0
	for _, g := range groups {
		width = max(width, len(g.name))
	}
	for _, g := range groups {
		fmt.Fprintf(&b, "%6d  %-*s   hashcat -m %d\n", g.count, width, g.name, g.mode)
	}
	if s.unknown > 0 {
		fmt.Fprintln(&b, s.st.paint(ansiBold, "UNRECOGNISED"))
		for _, u := range s.listed {
			fmt.Fprintln(&b, s.st.paint(ansiDim, fmt.Sprintf("  line %d  %s", u.n, u.short)))
		}
		if more := s.unknown - len(s.listed); more > 0 {
			fmt.Fprintln(&b, s.st.paint(ansiDim, fmt.Sprintf("  ... %d more not listed (%d in total)", more, s.unknown)))
		}
	}
	_, err := s.w.Write(b.Bytes())
	return err
}
