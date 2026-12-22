package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/zxndmxn/hash-identifier/hashid"
)

// sink takes results one at a time. close writes whatever is still pending.
type sink interface {
	add(result) error
	close() error
}

// textSink prints each block as it arrives. The first is held until a second
// one shows up, because only several hashes get "line N" labels.
type textSink struct {
	w     io.Writer
	st    style
	unit  string // "line" or "arg"
	count int
	first result
}

func (t *textSink) add(r result) error {
	r.where = fmt.Sprintf("%s %d", t.unit, r.n)
	t.count++
	switch t.count {
	case 1:
		t.first = r
		return nil
	case 2:
		if err := t.write(t.first, false); err != nil {
			return err
		}
	}
	return t.write(r, true)
}

func (t *textSink) write(r result, gap bool) error {
	var b bytes.Buffer
	if gap {
		b.WriteByte('\n')
	}
	writeText(&b, r, t.st)
	_, err := t.w.Write(b.Bytes())
	return err
}

func (t *textSink) close() error {
	if t.count != 1 {
		return nil
	}
	t.first.where = ""
	return t.write(t.first, false)
}

// jsonResult is the stable JSON shape: candidates is always an array, empty
// when nothing matched.
type jsonResult struct {
	Input      string             `json:"input"`
	Known      string             `json:"known,omitempty"`
	Candidates []hashid.Candidate `json:"candidates"`
}

// jsonSink writes the array element by element, byte for byte what encoding the
// whole slice with a two-space indent would give.
type jsonSink struct {
	w     io.Writer
	count int
}

func (j *jsonSink) add(r result) error {
	b, err := json.MarshalIndent(jsonResult{r.input, r.known, r.candidates}, "  ", "  ")
	if err != nil {
		return err
	}
	sep := ",\n  "
	if j.count == 0 {
		sep = "[\n  "
	}
	j.count++
	_, err = j.w.Write(append([]byte(sep), b...))
	return err
}

func (j *jsonSink) close() error {
	end := "\n]\n"
	if j.count == 0 {
		end = "[]\n"
	}
	_, err := io.WriteString(j.w, end)
	return err
}
