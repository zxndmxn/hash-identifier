package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxndmxn/hash-identifier/hashid"
)

const bom = "\ufeff"

func TestByteOrderMarkIsStripped(t *testing.T) {
	file := filepath.Join(t.TempDir(), "bom.txt")
	if err := os.WriteFile(file, []byte(bom+md5Hash+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]func() (int, string, string){
		"file":  func() (int, string, string) { return runCLI(t, "", "--json", "-f", file) },
		"stdin": func() (int, string, string) { return runCLI(t, bom+md5Hash+"\n", "--json") },
	} {
		code, out, errs := got()
		if code != 0 || !strings.Contains(out, `"input": "`+md5Hash+`"`) {
			t.Errorf("%s: exit %d, stderr %q, output %s", name, code, errs, out)
		}
	}
}

func TestLongLineIsReportedAndSkipped(t *testing.T) {
	in := md5Hash + "\n" + strings.Repeat("a", maxLine+1) + "\n" + bcryptHash + "\n"
	code, out, errs := runCLI(t, in)
	if code != 2 || !strings.Contains(errs, "line 2: longer than 1 MiB, skipped") {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	for _, w := range []string{"line 1  5f4dcc3b…cf99", "line 3  $2a$05$M…C.Ou"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q:\n%s", w, out)
		}
	}
	code, out, _ = runCLI(t, in, "--summary")
	if code != 2 || !strings.Contains(out, "2 lines, 0 unrecognised\n1 line over 1 MiB skipped") {
		t.Errorf("summary: exit %d\n%s", code, out)
	}
	code, out, _ = runCLI(t, strings.Repeat("a", 3*maxLine), "--json")
	if code != 2 || out != "[]\n" {
		t.Errorf("only a long line: exit %d, output %q", code, out)
	}
}

func TestLineLengthBoundary(t *testing.T) {
	exact := strings.Repeat("a", maxLine)
	cases := map[string]struct {
		in            string
		lines, longer int
	}{
		"at limit":            {exact, 1, 0},
		"at limit, LF":        {exact + "\n", 1, 0},
		"at limit, CRLF":      {exact + "\r\n", 1, 0},
		"one over":            {exact + "a\n", 0, 1},
		"one over, no LF":     {exact + "a", 0, 1},
		"long run of CR":      {exact + strings.Repeat("\r", 200_000) + "\nx\n", 1, 1},
		"long then short":     {exact + exact + "\nx", 1, 1},
		"blank lines ignored": {"\n\n \n", 0, 0},
	}
	for name, c := range cases {
		lines, longer := 0, 0
		err := eachLine(strings.NewReader(c.in),
			func(input) error { lines++; return nil },
			func(int) { longer++ })
		if err != nil || lines != c.lines || longer != c.longer {
			t.Errorf("%s: %d lines, %d too long, err %v; want %d and %d", name, lines, longer, err, c.lines, c.longer)
		}
	}
}

// The streamed array must be exactly what encoding the whole slice gives.
func TestStreamedJSONMatchesEncoder(t *testing.T) {
	inputs := []string{md5Hash, "<&> not a hash", "31d6cfe0d16ae931b73c59d7e0c089c0"}
	var all []jsonResult
	for _, in := range inputs {
		known, _ := hashid.Known(in)
		all = append(all, jsonResult{in, known, hashid.Identify(in)})
	}
	for n := 1; n <= len(all); n++ {
		var want bytes.Buffer
		enc := json.NewEncoder(&want)
		enc.SetIndent("", "  ")
		if err := enc.Encode(all[:n]); err != nil {
			t.Fatal(err)
		}
		_, got, _ := runCLI(t, strings.Join(inputs[:n], "\n"), "--json")
		if got != want.String() {
			t.Errorf("%d results:\n%s\nwant:\n%s", n, got, want.String())
		}
	}
}

func TestSummaryCapsUnrecognisedList(t *testing.T) {
	code, out, _ := runCLI(t, strings.Repeat("nope\n", maxListed+5), "--summary")
	if code != 1 || strings.Count(out, "  line ") != maxListed ||
		!strings.Contains(out, "25 lines, 25 unrecognised") ||
		!strings.Contains(out, "... 5 more not listed (25 in total)") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// Output for one line must appear before the rest of the input has arrived.
func TestOutputStreams(t *testing.T) {
	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan int)
	go func() {
		code := run([]string{"--json"}, pr, outW, io.Discard)
		outW.Close()
		done <- code
	}()
	go io.WriteString(pw, md5Hash+"\n"+strings.Repeat("\n", 100))
	first := make([]byte, 1)
	if _, err := io.ReadFull(outR, first); err != nil || first[0] != '[' {
		t.Fatalf("no output while input is still open: %q, %v", first, err)
	}
	go io.Copy(io.Discard, outR)
	pw.Close()
	if code := <-done; code != 0 {
		t.Errorf("exit %d", code)
	}
}
