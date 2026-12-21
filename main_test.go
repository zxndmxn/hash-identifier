package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	md5Hash    = "5f4dcc3b5aa765d61d8327deb882cf99"
	bcryptHash = "$2a$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou"
)

func runCLI(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func TestRunInputModes(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hashes.txt")
	if err := os.WriteFile(file, []byte(md5Hash+"\n\n  "+bcryptHash+"  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		stdin string
		args  []string
		want  []string
	}{
		{"argument", "", []string{md5Hash}, []string{md5Hash, "hashcat -m 0", "Raw-MD5"}},
		{"stdin", md5Hash + "\n", nil, []string{"hashcat -m 0"}},
		{"stdin dash", md5Hash + "\n", []string{"-f", "-"}, []string{"hashcat -m 0"}},
		{"file", "", []string{"-f", file}, []string{"hashcat -m 0", "hashcat -m 3200"}},
		{"two arguments", "", []string{md5Hash, bcryptHash}, []string{"hashcat -m 0", "hashcat -m 3200"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, out, errs := runCLI(t, c.stdin, c.args...)
			if code != 0 {
				t.Fatalf("exit %d, stderr %q", code, errs)
			}
			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Errorf("output missing %q:\n%s", w, out)
				}
			}
		})
	}
}

func TestRunExitCodes(t *testing.T) {
	cases := []struct {
		name  string
		stdin string
		args  []string
		want  int
	}{
		{"unknown input", "", []string{"nothash"}, 1},
		{"one unknown among known", "", []string{md5Hash, "nothash"}, 1},
		{"no input at all", "\n\n", nil, 2},
		{"missing file", "", []string{"-f", "/nonexistent/hashes.txt"}, 2},
		{"args and file together", "", []string{"-f", "x", md5Hash}, 2},
		{"unknown flag", "", []string{"--nope"}, 2},
		{"help", "", []string{"-h"}, 0},
		{"version", "", []string{"--version"}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if code, _, _ := runCLI(t, c.stdin, c.args...); code != c.want {
				t.Errorf("exit = %d, want %d", code, c.want)
			}
		})
	}
}

func TestRunJSON(t *testing.T) {
	code, out, _ := runCLI(t, "", "--json", md5Hash, "nothash")
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (one input unmatched)", code)
	}
	var got []struct {
		Input      string `json:"input"`
		Candidates []struct {
			Rank       int    `json:"rank"`
			Name       string `json:"name"`
			Hashcat    *int   `json:"hashcat_mode"`
			John       string `json:"john_format"`
			Confidence string `json:"confidence"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, out)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 results, got %d", len(got))
	}
	top := got[0].Candidates[0]
	if got[0].Input != md5Hash || top.Name != "MD5" || top.Rank != 1 || top.Hashcat == nil || *top.Hashcat != 0 ||
		top.John != "Raw-MD5" || top.Confidence != "medium" {
		t.Errorf("unexpected top candidate: %+v", top)
	}
	if got[1].Candidates == nil || len(got[1].Candidates) != 0 {
		t.Errorf("unmatched input must give an empty array, got %+v", got[1].Candidates)
	}
	if !strings.Contains(out, `"candidates": []`) {
		t.Errorf("empty candidates must serialise as [], not null:\n%s", out)
	}
}

func TestTextOutputShowsDashWhenJohnHasNoFormat(t *testing.T) {
	_, out, _ := runCLI(t, "", "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8")
	if !strings.Contains(out, "SHA3-256") || !strings.Contains(out, "john -  ") {
		t.Errorf("SHA3-256 line should show john -:\n%s", out)
	}
}

func TestKnownValueShownAboveRanking(t *testing.T) {
	const emptyNT = "31d6cfe0d16ae931b73c59d7e0c089c0"
	_, out, _ := runCLI(t, "", emptyNT)
	k := strings.Index(out, "  known: NTLM hash of an empty password")
	r := strings.Index(out, "  1. ")
	if k < 0 || r < 0 || k > r {
		t.Errorf("known line must come before the ranking:\n%s", out)
	}
	_, plain, _ := runCLI(t, "", md5Hash)
	if strings.Contains(plain, "known:") {
		t.Errorf("ordinary hash must not print a known line:\n%s", plain)
	}
	_, js, _ := runCLI(t, "", "--json", emptyNT, md5Hash)
	var got []struct {
		Known string `json:"known"`
	}
	if err := json.Unmarshal([]byte(js), &got); err != nil {
		t.Fatal(err)
	}
	if got[0].Known != "NTLM hash of an empty password (also MD4 of empty input)" || got[1].Known != "" {
		t.Errorf("json known fields wrong: %+v", got)
	}
	if strings.Count(js, `"known"`) != 1 {
		t.Errorf("known must be omitted when empty:\n%s", js)
	}
}
