package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zxndmxn/hash-identifier/hashid"
)

var version = "0.0.0-dev"

const usage = `hash-identifier: guess the algorithm behind a hash.

Usage:
  hash-identifier [flags] [hash ...]
  hash-identifier [flags] -f hashes.txt
  cat hashes.txt | hash-identifier [flags]

With no hash arguments and no -f, hashes are read from stdin, one per line.
Blank lines are skipped. Flags must come before the hashes.

Flags:
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// result pairs an input line with its ranked guesses.
type result struct {
	input      string
	known      string
	candidates []hashid.Candidate
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hash-identifier", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("f", "", "read hashes from `file` (use - for stdin)")
	asJSON := fs.Bool("json", false, "print results as JSON (one array of objects)")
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
		fmt.Fprintln(stdout, "hash-identifier", version)
		return 0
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
	for _, in := range inputs {
		cands := hashid.Identify(in)
		if len(cands) == 0 {
			unknown++
		}
		known, _ := hashid.Known(in)
		results = append(results, result{in, known, cands})
	}
	if *asJSON {
		if err := writeJSON(stdout, results); err != nil {
			fmt.Fprintln(stderr, "hash-identifier:", err)
			return 2
		}
	} else {
		for i, r := range results {
			if i > 0 {
				fmt.Fprintln(stdout)
			}
			writeText(stdout, r)
		}
	}
	if unknown > 0 {
		return 1
	}
	return 0
}

// collect gathers hashes from arguments, a file, or stdin, in that priority.
func collect(args []string, file string, stdin io.Reader) ([]string, error) {
	if len(args) > 0 && file != "" {
		return nil, fmt.Errorf("give hashes as arguments or with -f, not both")
	}
	if len(args) > 0 {
		return args, nil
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

func readLines(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}

func writeText(w io.Writer, r result) {
	fmt.Fprintln(w, r.input)
	if r.known != "" {
		fmt.Fprintln(w, "  known: "+r.known)
	}
	if len(r.candidates) == 0 {
		fmt.Fprintln(w, "  no match")
		return
	}
	for _, c := range r.candidates {
		john := "-"
		if c.John != "" {
			john = "--format=" + c.John
		}
		line := fmt.Sprintf("  %d. %-28s hashcat -m %-5d john %-22s %s", c.Rank, c.Name, c.Hashcat, john, c.Confidence)
		if c.Note != "" {
			line += "  (" + c.Note + ")"
		}
		fmt.Fprintln(w, line)
	}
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
