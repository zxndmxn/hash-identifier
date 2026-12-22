package main

import (
	"cmp"
	"fmt"
	"io"
	"slices"
)

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// writeSummary counts inputs by their best guess, most common first, then
// lists the lines that matched nothing.
func writeSummary(w io.Writer, rs []result, s style) {
	type group struct {
		name        string
		mode, count int
	}
	var groups []group
	var unknown []result
	index := map[string]int{}
	for _, r := range rs {
		if len(r.candidates) == 0 {
			unknown = append(unknown, r)
			continue
		}
		best := r.candidates[0]
		i, ok := index[best.Name]
		if !ok {
			i = len(groups)
			index[best.Name] = i
			groups = append(groups, group{name: best.Name, mode: best.Hashcat})
		}
		groups[i].count++
	}
	slices.SortFunc(groups, func(a, b group) int {
		return cmp.Or(cmp.Compare(b.count, a.count), cmp.Compare(a.name, b.name))
	})

	fmt.Fprintln(w, s.paint(ansiDim, fmt.Sprintf("%s, %d unrecognised", plural(len(rs), "line"), len(unknown))))
	width := 0
	for _, g := range groups {
		width = max(width, len(g.name))
	}
	for _, g := range groups {
		fmt.Fprintf(w, "%6d  %-*s   hashcat -m %d\n", g.count, width, g.name, g.mode)
	}
	if len(unknown) == 0 {
		return
	}
	fmt.Fprintln(w, s.paint(ansiBold, "UNRECOGNISED"))
	for _, r := range unknown {
		fmt.Fprintln(w, s.paint(ansiDim, fmt.Sprintf("  line %d  %s", r.n, shorten(r.input))))
	}
}
