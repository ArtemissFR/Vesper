package main

import (
	"strings"
	"testing"
	"time"
)

func TestRecorderReport(t *testing.T) {
	oldP, oldS := snapProcs, snapSystem
	defer func() { snapProcs, snapSystem = oldP, oldS }()
	step := 0
	snapProcs = func() ([]procSnap, bool, error) {
		s := float64(step)
		return []procSnap{
			{PID: 10, Name: "sqlservr.exe", User: `DOM\svc_sql`, CPU: s * 1.5, WS: 900 << 20, IO: uint64(step) << 20, Start: 1},
			{PID: 20, Name: "chrome.exe", User: `DOM\jdupont`, CPU: s * 0.1, WS: 300 << 20, Start: 2},
		}, false, nil
	}
	snapSystem = func() (sysSnap, error) {
		s := float64(step)
		busy := s * 0.3
		if step >= 3 && step <= 5 {
			busy = 0.9 + s*0.95
		}
		return sysSnap{Busy: busy, Total: s * 1.0, MemUsed: 6 << 30, MemTotal: 8 << 30}, nil
	}
	r := &recorder{}
	if err := r.begin(time.Hour, time.Hour); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 8; i++ {
		step = i
		r.prevT = time.Now().Add(-time.Second)
		r.sample()
	}
	rep := r.end()
	if rep.Samples != 8 || len(rep.Procs) != 2 || rep.Procs[0].Name != "sqlservr.exe" {
		t.Fatalf("%+v", rep)
	}
	if rep.Users[0].User != `DOM\svc_sql` {
		t.Fatal(rep.Users)
	}
	if len(rep.Slow) != 1 || rep.Slow[0].Why != "processeur" || rep.Slow[0].Culprit[0].Name != "sqlservr.exe" {
		t.Fatalf("lenteurs %+v", rep.Slow)
	}
	if r.begin(time.Hour, time.Hour) != nil {
		t.Fatal("nouvel enregistrement refusé")
	}
	r.end()
}

func TestEvXPath(t *testing.T) {
	x, err := evXPath(evQuery{Levels: []int{1, 2}, Hours: 24, Source: "Service Control Manager", EventID: 7031})
	if err != nil || x != "*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= 86400000] and Provider[@Name='Service Control Manager'] and EventID=7031]]" {
		t.Fatal(x, err)
	}
	if _, err := evXPath(evQuery{Source: "x' or 1=1"}); err == nil {
		t.Fatal("source acceptée")
	}
	x, _ = evXPath(evQuery{From: "2026-12-11T10:00:00.000Z", To: "2026-12-11T11:00:00Z"})
	if !strings.Contains(x, "@SystemTime>='2026-12-11T10:00:00.000Z' and @SystemTime<='2026-12-11T11:00:00Z'") {
		t.Fatal(x)
	}
	if x, _ := evXPath(evQuery{}); x != "*" {
		t.Fatal(x)
	}
}

func TestEvParse(t *testing.T) {
	raw := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager'/><EventID Qualifiers='49152'>7031</EventID><Level>2</Level><TimeCreated SystemTime='2026-12-11T10:12:00.1234567Z'/><EventRecordID>4521</EventRecordID><Computer>SRV-APP03</Computer><Security/></System><EventData><Data Name='param1'>W3SVC</Data></EventData><RenderingInfo Culture='fr-FR'><Message>Le service W3SVC s'est arrêté de façon inattendue.</Message><Level>Erreur</Level><Task></Task><Keywords><Keyword>Classique</Keyword></Keywords></RenderingInfo></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Kernel-General'/><EventID>16</EventID><Level>4</Level><TimeCreated SystemTime='2026-12-11T09:00:00Z'/><EventRecordID>4500</EventRecordID></System></Event>`
	l, err := evParse(raw)
	if err != nil || len(l) != 2 || l[0].ID != 7031 || l[0].Level != 2 || !strings.Contains(l[0].Message, "arrêté") || l[0].Data != "param1 : W3SVC" || l[0].Keywords != "Classique" {
		t.Fatalf("%+v %v", l, err)
	}
	if utf16Text([]byte{0xFF, 0xFE, 'a', 0, 0xE9, 0}) != "aé" {
		t.Fatal("utf16")
	}
}
