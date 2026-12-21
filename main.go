package main

import (
	"fmt"
	"os"
)

const version = "0.0.0-dev"

func main() {
	fmt.Fprintf(os.Stderr, "hash-identifier %s: not implemented yet\n", version)
	os.Exit(2)
}
