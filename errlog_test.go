package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestErrLog(t *testing.T) {
	initErrLog(t.TempDir())
	defer func() { errPath = "" }()
	errNow = func() time.Time { return time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC) }
	defer func() { errNow = time.Now }()
	logErr("centreon", "test", hostOf("https://user:pw@centreon.local/centreon?x=1"), errors.New("accès refusé\nligne 2 | pipe"))
	logErr("gemini", "cve", "", "API key not valid: AIzaSyA1234567890abcdefghijklmnopqrstu, token=ABCDEF password: secret123 ghp_abcdefghijklmnopqrstuvwxyz0123")
	logErr("x", "y", "", nil)
	l := errLines()
	if len(l) != 2 {
		t.Fatal(l)
	}
	if l[0] != "2026-12-02 12:00:00 | centreon | test | centreon.local | accès refusé ligne 2 pipe" {
		t.Fatal(l[0])
	}
	for _, s := range []string{"AIza", "ABCDEF", "secret123", "ghp_", "pw@"} {
		if strings.Contains(strings.Join(l, "\n"), s) {
			t.Fatal("secret journalisé :", s, l)
		}
	}
	big := strings.Repeat("x", 400)
	for i := 0; i < 1500; i++ {
		logErr("veille", "cve", "nvd", big)
	}
	fi, _ := os.Stat(errPath)
	if fi.Size() > errLogMax+2000 {
		t.Fatal("journal non limité", fi.Size())
	}
	if filepath.Base(errPath) != "vesper-errors.log" {
		t.Fatal(errPath)
	}
}
