package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
