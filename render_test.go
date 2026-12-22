package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxndmxn/hash-identifier/hashid"
)

const emptyNT = "31d6cfe0d16ae931b73c59d7e0c089c0"

func render(input string, s style) string {
	var b bytes.Buffer
	known, _ := hashid.Known(input)
	writeText(&b, result{input: input, known: known, candidates: hashid.Identify(input)}, s)
	return b.String()
}

func TestLayout(t *testing.T) {
	got := strings.Split(strings.TrimRight(render(emptyNT, style{}), "\n"), "\n")
	want := []string{
		"31d6cfe0…89c0  32 chars  hex",
		"KNOWN  empty-password NTLM",
		"▶ NTLM                    hashcat -m 1000   john --format=NT        known",
		"  MD5                     hashcat -m 0      john --format=Raw-MD5",
		"  MD4                     hashcat -m 900    john --format=Raw-MD4",
		"  LM (full, two halves)   hashcat -m 3000   john --format=LM",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestLastWord(t *testing.T) {
	for input, want := range map[string]string{emptyNT: "known", bcryptHash: "likely", md5Hash: "possible"} {
		var best string
		for _, l := range strings.Split(render(input, style{}), "\n") {
			if strings.HasPrefix(l, "▶") {
				best = l
			}
		}
		if !strings.HasSuffix(best, "   "+want) {
			t.Errorf("%s: best line %q should end in %q", input, best, want)
		}
	}
}

func TestNotesOnlyWithExplain(t *testing.T) {
	plain := render(emptyNT, style{})
	full := render(emptyNT, style{explain: true})
	for _, w := range []string{"two 16-hex halves", "also MD4 of empty input"} {
		if strings.Contains(plain, w) || !strings.Contains(full, w) {
			t.Errorf("%q must appear only with --explain", w)
		}
	}
}

func TestColor(t *testing.T) {
	got := render(emptyNT, style{color: true})
	for _, w := range []string{ansiDim + "31d6cfe0", ansiBold + "KNOWN", ansiRed + "▶ NTLM", ansiDim + "  MD5"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in %q", w, got)
		}
	}
}

func TestNoEscapesWhenNotATerminal(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	t.Setenv("NO_COLOR", "")
	if useColor(f, false) || useColor(&bytes.Buffer{}, false) {
		t.Error("colour must be off for files and pipes")
	}
	// /dev/null is a character device, so it stands in for a terminal here.
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if !useColor(null, false) || useColor(null, true) {
		t.Error("--no-color must switch colour off")
	}
	t.Setenv("NO_COLOR", "1")
	if useColor(null, false) {
		t.Error("NO_COLOR must switch colour off")
	}
}

func TestInputEscapesAreNeutralised(t *testing.T) {
	if got := render("\x1b[31mevil", style{}); strings.Contains(got, "\x1b") {
		t.Errorf("escape from input reached output: %q", got)
	}
}
