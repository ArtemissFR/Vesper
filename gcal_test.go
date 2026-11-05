package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func fakeGoogle(t *testing.T, reauth *bool) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/token":
			r.ParseForm()
			if *reauth {
				w.WriteHeader(400)
				io.WriteString(w, `{"error":"invalid_grant"}`)
				return
			}
			if r.Form.Get("grant_type") == "authorization_code" && (r.Form.Get("code_verifier") == "" || r.Form.Get("client_secret") != "sec" || r.Form.Get("code") != "CODE") {
				t.Errorf("échange incomplet : %v", r.Form)
			}
			io.WriteString(w, `{"access_token":"AT","refresh_token":"RT"}`)
		case strings.HasSuffix(r.URL.Path, "/calendarList"):
			if r.Header.Get("Authorization") != "Bearer AT" {
				w.WriteHeader(401)
				return
			}
			io.WriteString(w, `{"items":[{"id":"moi@x.fr","summary":"Moi","backgroundColor":"#123456","primary":true,"selected":true},{"id":"masque","summary":"Masqué","selected":false},{"id":"ko","summary":"Ko","selected":true}]}`)
		case strings.Contains(r.URL.Path, "/ko/"):
			w.WriteHeader(403)
		case strings.Contains(r.URL.Path, "masque"):
			t.Error("agenda masqué interrogé")
		default:
			if r.URL.Query().Get("singleEvents") != "true" {
				t.Error("récurrences non développées")
			}
			io.WriteString(w, `{"items":[{"summary":"Tard","start":{"dateTime":"2026-11-10T15:00:00+01:00"},"end":{"dateTime":"2026-11-10T16:00:00+01:00"},"htmlLink":"https://calendar.google.com/e"},
			{"summary":"Lieu","eventType":"workingLocation","start":{"date":"2026-11-10"},"end":{"date":"2026-11-11"}},
			{"summary":"Refusé","start":{"date":"2026-11-10"},"end":{"date":"2026-11-11"},"attendees":[{"self":true,"responseStatus":"declined"}]},
			{"start":{"date":"2026-11-09"},"end":{"date":"2026-11-10"},"htmlLink":"javascript:alert(1)"}]}`)
		}
	}))
	t.Cleanup(s.Close)
	gAuthURL, gTokenURL, gAPI, gClient = s.URL+"/auth", s.URL+"/token", s.URL, s.Client()
	return s
}

func TestGcalFlow(t *testing.T) {
	re := false
	fakeGoogle(t, &re)
	id := "1.apps.googleusercontent.com"
	if _, err := gStart("mauvais", "sec"); err == nil {
		t.Fatal("identifiant invalide accepté")
	}
	raw, err := gStart(id, "sec")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	q := u.Query()
	if q.Get("scope") != gScope || q.Get("code_challenge_method") != "S256" || q.Get("access_type") != "offline" || q.Get("client_secret") != "" {
		t.Fatal(raw)
	}
	cb := q.Get("redirect_uri")
	if !strings.HasPrefix(cb, "http://127.0.0.1:") {
		t.Fatal(cb)
	}
	cl := &http.Client{Timeout: 5 * time.Second}
	r, err := cl.Get(cb + "?state=faux&code=CODE")
	if err != nil || r.StatusCode != 403 {
		t.Fatal("état falsifié accepté", err)
	}
	r.Body.Close()
	if gPoll()["status"] == "ok" {
		t.Fatal("connexion validée sans état")
	}
	r, err = cl.Get(cb + "?state=" + url.QueryEscape(q.Get("state")) + "&code=CODE")
	if err != nil || r.StatusCode != 200 {
		t.Fatal(err)
	}
	r.Body.Close()
	p := gPoll()
	if p["status"] != "ok" || p["refresh"] != "RT" {
		t.Fatal(p)
	}
	if gPoll()["status"] != "none" {
		t.Fatal("jeton remis deux fois")
	}
	res, err := gEvents(id, "sec", "RT", "2026-11-01T00:00:00+01:00", "2026-12-01T00:00:00+01:00")
	if err != nil {
		t.Fatal(err)
	}
	ev := res["events"].([]gEvent)
	if len(ev) != 2 || ev[0].Title != "Sans titre" || !ev[0].AllDay || ev[0].Link != "" || ev[1].Title != "Tard" || ev[1].Link == "" {
		j, _ := json.Marshal(ev)
		t.Fatal(string(j))
	}
	if res["account"] != "moi@x.fr" || res["partial"] != true {
		t.Fatal(res)
	}
	if _, err := gEvents(id, "sec", "RT", "2026-01-01T00:00:00Z", "2026-12-01T00:00:00Z"); err == nil {
		t.Fatal("période trop longue acceptée")
	}
	re = true
	if _, err := gEvents(id, "sec", "RT", "2026-11-01T00:00:00+01:00", "2026-12-01T00:00:00+01:00"); err != errGReauth {
		t.Fatal(err)
	}
}
