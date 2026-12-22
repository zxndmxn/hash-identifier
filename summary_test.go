package main

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

const mixed = md5Hash + "\n\nnot-a-hash\n" + bcryptHash + "\n" + md5Hash + "\n"

func TestSummary(t *testing.T) {
	code, out, errs := runCLI(t, mixed, "--summary")
	want := `4 lines, 1 unrecognised
     2  MD5      hashcat -m 0
     1  bcrypt   hashcat -m 3200
UNRECOGNISED
  line 3  not-a-hash
`
	if code != 1 || out != want {
		t.Errorf("exit %d, stderr %q, got:\n%s\nwant:\n%s", code, errs, out, want)
	}
}

func TestSummaryRejectsArgumentsAndJSON(t *testing.T) {
	for _, args := range [][]string{{"--summary", md5Hash}, {"--summary", "--json"}} {
		if code, out, _ := runCLI(t, mixed, args...); code != 2 || out != "" {
			t.Errorf("%v: exit %d, output %q", args, code, out)
		}
	}
}

func TestLineNumbersOnlyForSeveralHashes(t *testing.T) {
	_, many, _ := runCLI(t, mixed)
	for _, w := range []string{"line 1  ", "line 3  not-a-hash", "line 4  ", "line 5  "} {
		if !strings.Contains(many, w) {
			t.Errorf("missing %q:\n%s", w, many)
		}
	}
	_, args, _ := runCLI(t, "", md5Hash, bcryptHash)
	if !strings.Contains(args, "arg 2  ") {
		t.Errorf("arguments should be numbered:\n%s", args)
	}
	if _, one, _ := runCLI(t, md5Hash+"\n"); strings.Contains(one, "line ") {
		t.Errorf("a single hash needs no line number:\n%s", one)
	}
}

// Every flag the program defines must be offered by the completion script.
func TestBashCompletion(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	out, err := exec.Command(bash, "-c", `source completions/hash-identifier.bash
COMP_WORDS=(hash-identifier -); COMP_CWORD=1; _hash_identifier; printf '%s\n' "${COMPREPLY[@]}"`).Output()
	if err != nil {
		t.Fatal(err)
	}
	offered := map[string]bool{}
	for _, f := range strings.Fields(string(out)) {
		offered[strings.TrimLeft(f, "-")] = true
	}
	_, _, help := runCLI(t, "", "-h")
	flags := regexp.MustCompile(`(?m)^  -([a-z-]+)`).FindAllStringSubmatch(help, -1)
	if len(flags) == 0 {
		t.Fatal("no flags found in help")
	}
	for _, m := range flags {
		if !offered[m[1]] {
			t.Errorf("completion does not offer %q (got %q)", m[1], out)
		}
	}
}
