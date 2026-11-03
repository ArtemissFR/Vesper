//go:build !windows

package main

import (
	"fmt"
	"os"
)

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}

func runNative(string) bool { return false }

func focusExisting() bool { return false }
