//go:build !windows

package main

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
)

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}

func runNative(string) bool { return false }

func focusExisting() bool { return false }

const autostartAvailable = false

func autostartEnabled() bool { return false }

func setAutostart(bool) error { return nil }

func refreshAutostart() {}

func pickFolder() string { return "" }

func openExternal(string) {}

const canOpenFiles = false

func openShot(string, bool) {}

func defaultShotDir() string {
	h, _ := os.UserHomeDir()
	return filepath.Join(h, "Pictures", "Screenshots")
}

func feedProxy(r *http.Request) (*url.URL, error) { return http.ProxyFromEnvironment(r) }
