package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"

	"github.com/zxndmxn/hash-identifier/hashid"
)

var version = "0.0.0-dev"

const usage = `hash-identifier: guess the algorithm behind a hash.

Usage:
  hash-identifier [flags] [hash ...]
  hash-identifier [flags] -f hashes.txt
  cat hashes.txt | hash-identifier [flags]
  hash-identifier --summary -f hashes.txt

With no hash arguments and no -f, hashes are read from stdin, one per line.
Blank lines are skipped. Flags must come before the hashes.

Flags:
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// input is one hash and where it came from: its line number in a file or
// stdin, or its position among the arguments.
type input struct {
	text string
	n    int
}

// result pairs an input line with its ranked guesses.
type result struct {
	input      string
	known      string
	candidates []hashid.Candidate
	n          int    // line or argument number
	where      string // "line 3"; empty when there is only one hash
}

// buildVersion falls back to the module version, so "go install ...@v1.2.3"
// reports it without -ldflags.
func buildVersion() string {
	if version == "0.0.0-dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			return bi.Main.Version
		}
	}
	return version
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hash-identifier", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("f", "", "read hashes from `file` (use - for stdin)")
	asJSON := fs.Bool("json", false, "print results as JSON (one array of objects)")
	explain := fs.Bool("explain", false, "add notes, caveats and why the best guess was picked")
	noColor := fs.Bool("no-color", false, "never colour the output (NO_COLOR also works)")
	summary := fs.Bool("summary", false, "count best guesses and list unrecognised lines (file or stdin only)")
	showVersion := fs.Bool("version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "hash-identifier", buildVersion())
		return 0
	}

	if *summary && (*asJSON || fs.NArg() > 0) {
		fmt.Fprintln(stderr, "hash-identifier: --summary reads a file or stdin and cannot be combined with --json")
		return 2
	}

	inputs, err := collect(fs.Args(), *file, stdin)
	if err != nil {
		fmt.Fprintln(stderr, "hash-identifier:", err)
		return 2
	}
	if len(inputs) == 0 {
		fmt.Fprintln(stderr, "hash-identifier: no input (give a hash, -f file, or pipe stdin)")
		return 2
	}

	results := make([]result, 0, len(inputs))
	unknown := 0
	unit := "line"
	if fs.NArg() > 0 {
		unit = "arg"
	}
	for _, in := range inputs {
		cands := hashid.Identify(in.text)
		if len(cands) == 0 {
			unknown++
		}
		known, _ := hashid.Known(in.text)
		r := result{input: in.text, known: known, candidates: cands, n: in.n}
		if len(inputs) > 1 {
			r.where = fmt.Sprintf("%s %d", unit, in.n)
		}
		results = append(results, r)
	}
	if *asJSON {
		if err := writeJSON(stdout, results); err != nil {
			fmt.Fprintln(stderr, "hash-identifier:", err)
			return 2
		}
	} else if st := (style{color: useColor(stdout, *noColor), explain: *explain}); *summary {
		writeSummary(stdout, results, st)
	} else {
		for i, r := range results {
			if i > 0 {
				fmt.Fprintln(stdout)
			}
			writeText(stdout, r, st)
		}
	}
	if unknown > 0 {
		return 1
	}
	return 0
}

// collect gathers hashes from arguments, a file, or stdin, in that priority.
func collect(args []string, file string, stdin io.Reader) ([]input, error) {
	if len(args) > 0 && file != "" {
		return nil, fmt.Errorf("give hashes as arguments or with -f, not both")
	}
	if len(args) > 0 {
		out := make([]input, len(args))
		for i, a := range args {
			out[i] = input{a, i + 1}
		}
		return out, nil
	}
	var r io.Reader = stdin
	if file != "" && file != "-" {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	return readLines(r)
}

func readLines(r io.Reader) ([]input, error) {
	var out []input
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for n := 1; sc.Scan(); n++ {
		text := sc.Text()
		if n == 1 {
			text = strings.TrimPrefix(text, "\ufeff") // UTF-8 byte order mark
		}
		if line := strings.TrimSpace(text); line != "" {
			out = append(out, input{line, n})
		}
	}
	return out, sc.Err()
}

// jsonResult is the stable JSON shape: candidates is always an array, empty
// when nothing matched.
type jsonResult struct {
	Input      string             `json:"input"`
	Known      string             `json:"known,omitempty"`
	Candidates []hashid.Candidate `json:"candidates"`
}

func writeJSON(w io.Writer, rs []result) error {
	out := make([]jsonResult, len(rs))
	for i, r := range rs {
		out[i] = jsonResult{Input: r.input, Known: r.known, Candidates: r.candidates}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
