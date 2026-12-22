package main

import (
	"bufio"
	"bytes"
	"io"
	"strings"
)

// maxLine is the longest line read from a file or stdin, without its newline.
const maxLine = 1 << 20

var byteOrderMark = []byte("\ufeff")

// eachLine calls fn for every non-blank line of r, one at a time, so memory
// does not grow with the size of the input. A line over maxLine is never held
// in full: tooLong gets its number and reading carries on.
func eachLine(r io.Reader, fn func(input) error, tooLong func(n int)) error {
	br := bufio.NewReaderSize(r, 64*1024)
	if head, _ := br.Peek(len(byteOrderMark)); bytes.Equal(head, byteOrderMark) {
		br.Discard(len(byteOrderMark))
	}
	var line []byte
	for n := 1; ; n++ {
		line = line[:0]
		long := false
		var chunk []byte
		var err error
		for {
			chunk, err = br.ReadSlice('\n')
			if !long {
				line = append(line, chunk...)
				long = len(line) > maxLine+len("\r\n")
			}
			if err != bufio.ErrBufferFull {
				break
			}
		}
		if err != nil && err != io.EOF {
			return err
		}
		if !long {
			body := bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
			long = len(body) > maxLine
		}
		if long {
			tooLong(n)
		} else if text := strings.TrimSpace(string(line)); text != "" {
			if ferr := fn(input{text, n}); ferr != nil {
				return ferr
			}
		}
		if err == io.EOF {
			return nil
		}
	}
}
