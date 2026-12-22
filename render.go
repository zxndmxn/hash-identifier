package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"

	"github.com/zxndmxn/hash-identifier/hashid"
)

const (
	ansiReset = "\x1b[0m"
	ansiBold  = "\x1b[1m"
	ansiDim   = "\x1b[38;5;245m"
	ansiRed   = "\x1b[1;38;5;203m" // bold red, the accent
)

type style struct {
	color   bool
	explain bool
}

func (s style) paint(code, text string) string {
	if !s.color {
		return text
	}
	return code + text + ansiReset
}

// useColor is true only for a terminal, with NO_COLOR unset or empty and
// --no-color not given.
func useColor(w io.Writer, noColor bool) bool {
	if noColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// shorten keeps the first 8 and last 4 characters. Unprintable runes become
// "?" so input can never send escape codes to the terminal.
func shorten(s string) string {
	r := []rune(s)
	for i, c := range r {
		if !unicode.IsPrint(c) {
			r[i] = '?'
		}
	}
	if len(r) <= 13 {
		return string(r)
	}
	return string(r[:8]) + "…" + string(r[len(r)-4:])
}

func isHex(s string) bool {
	return s != "" && strings.Trim(s, "0123456789abcdefABCDEF") == ""
}

func charset(s string) string {
	switch {
	case isHex(s):
		return "hex"
	case strings.HasPrefix(s, "*") && isHex(s[1:]):
		return "* + hex"
	case strings.HasPrefix(s, "$"):
		return "$ crypt format"
	}
	return "mixed"
}

// word is the plain-language strength of the best guess.
func word(known string, c hashid.Candidate) string {
	switch {
	case known != "":
		return "known"
	case c.Confidence == hashid.High:
		return "likely"
	}
	return "possible"
}

func johnArg(name string) string {
	if name == "" {
		return "-"
	}
	return "--format=" + name
}

func writeText(w io.Writer, r result, s style) {
	in := strings.TrimSpace(r.input)
	head := fmt.Sprintf("%s  %d chars  %s", shorten(in), len([]rune(in)), charset(in))
	if r.where != "" {
		head = r.where + "  " + head
	}
	fmt.Fprintln(w, s.paint(ansiDim, head))
	if label, ok := hashid.ShortLabel(in); ok {
		fmt.Fprintln(w, s.paint(ansiBold, "KNOWN  "+label))
	}
	if len(r.candidates) == 0 {
		fmt.Fprintln(w, "  no match")
		return
	}

	nameW, modeW := 0, 0
	for _, c := range r.candidates {
		nameW = max(nameW, len(c.Name))
		modeW = max(modeW, len(fmt.Sprint(c.Hashcat)))
	}
	johnW := 0
	for _, c := range r.candidates {
		johnW = max(johnW, len(johnArg(c.John)))
	}
	row := func(c hashid.Candidate) string {
		return fmt.Sprintf("%-*s   hashcat -m %-*d   john %-*s", nameW, c.Name, modeW, c.Hashcat, johnW, johnArg(c.John))
	}

	best := r.candidates[0]
	fmt.Fprintln(w, s.paint(ansiRed, "▶ "+row(best)+"   "+word(r.known, best)))
	for _, c := range r.candidates[1:] {
		fmt.Fprintln(w, s.paint(ansiDim, "  "+strings.TrimRight(row(c), " ")))
	}

	if !s.explain {
		return
	}
	if r.known != "" {
		fmt.Fprintln(w, s.paint(ansiDim, "  known: "+r.known))
	}
	for _, c := range r.candidates {
		if c.Note != "" {
			fmt.Fprintln(w, s.paint(ansiDim, "  note: "+c.Name+": "+c.Note))
		}
	}
	why := "only length and charset matched, so other algorithms can share this shape"
	switch word(r.known, best) {
	case "known":
		why = "the whole input is a published value"
	case "likely":
		why = "its prefix or layout is specific to this algorithm"
	}
	fmt.Fprintln(w, s.paint(ansiDim, "  why "+word(r.known, best)+": "+why))
}
