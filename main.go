package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"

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

	unit := "line"
	if fs.NArg() > 0 {
		unit = "arg"
		if *file != "" {
			fmt.Fprintln(stderr, "hash-identifier: give hashes as arguments or with -f, not both")
			return 2
		}
	}
	var source io.Reader = stdin
	if *file != "" && *file != "-" {
		f, err := os.Open(*file)
		if err != nil {
			fmt.Fprintln(stderr, "hash-identifier:", err)
			return 2
		}
		defer f.Close()
		source = f
	}

	st := style{color: useColor(stdout, *noColor), explain: *explain}
	var sum *summarySink
	var out sink = &textSink{w: stdout, st: st, unit: unit}
	switch {
	case *asJSON:
		out = &jsonSink{w: stdout}
	case *summary:
		sum = newSummarySink(stdout, st)
		out = sum
	}

	total, unknown, skipped := 0, 0, 0
	handle := func(in input) error {
		cands := hashid.Identify(in.text)
		if len(cands) == 0 {
			unknown++
		}
		total++
		known, _ := hashid.Known(in.text)
		return out.add(result{input: in.text, known: known, candidates: cands, n: in.n})
	}

	var err error
	if fs.NArg() > 0 {
		for i, a := range fs.Args() {
			if err = handle(input{a, i + 1}); err != nil {
				break
			}
		}
	} else {
		err = eachLine(source, handle, func(n int) {
			skipped++
			fmt.Fprintf(stderr, "hash-identifier: line %d: longer than 1 MiB, skipped\n", n)
		})
	}
	if err == nil && total == 0 && skipped == 0 {
		fmt.Fprintln(stderr, "hash-identifier: no input (give a hash, -f file, or pipe stdin)")
		return 2
	}
	if err == nil {
		if sum != nil {
			sum.skipped = skipped
		}
		err = out.close()
	}
	switch {
	case err != nil:
		fmt.Fprintln(stderr, "hash-identifier:", err)
		return 2
	case skipped > 0:
		return 2
	case unknown > 0:
		return 1
	}
	return 0
}
