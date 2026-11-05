package main

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestVeilleURL(t *testing.T) {
	n := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	ok := map[[2]string]string{
		{"eol", "windows-server"}:                        "https://endoflife.date/api/windows-server.json",
		{"release", "microsoft/PowerShell"}:              "https://api.github.com/repos/microsoft/PowerShell/releases/latest",
		{"status", "https://www.githubstatus.com/x?y=1"}: "https://www.githubstatus.com/api/v2/summary.json",
	}
	for k, want := range ok {
		if u, err := veilleURL(k[0], k[1], n); err != nil || u != want {
			t.Fatal(k, u, err)
		}
	}
	u, err := veilleURL("cve", "windows server", n)
	if err != nil || !strings.Contains(u, "keywordSearch=windows+server") || !strings.Contains(u, "pubStartDate=2026-10-06") {
		t.Fatal(u, err)
	}
	u, err = veilleURL("school", "Zone B", n)
	p, _ := url.Parse(u)
	if err != nil || !strings.Contains(p.Query().Get("where"), `zones="Zone B" and end_date>=date'2026-11-05'`) {
		t.Fatal(u, err)
	}
	for _, k := range [][2]string{{"eol", "../secret"}, {"eol", "a/b"}, {"release", "a/../b"}, {"release", "seul"}, {"status", "http://x.fr"}, {"status", "file:///etc"}, {"school", `Zone B" or "1`}, {"autre", "x"}, {"cve", ""}} {
		if u, err := veilleURL(k[0], k[1], n); err == nil {
			t.Fatal("accepté", k, u)
		}
	}
}
