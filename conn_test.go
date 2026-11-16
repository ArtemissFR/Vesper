package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func fakeCentreon(t *testing.T, tls bool) *httptest.Server {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/centreon/api/latest/login":
			var b struct {
				Security struct {
					Credentials struct{ Login, Password string }
				}
			}
			json.NewDecoder(r.Body).Decode(&b)
			if b.Security.Credentials.Password != "pw" {
				w.WriteHeader(401)
				return
			}
			io.WriteString(w, `{"security":{"token":"TK"}}`)
		case "/centreon/api/latest/logout":
		case "/centreon/api/latest/monitoring/resources":
			if r.Header.Get("X-AUTH-TOKEN") != "TK" {
				w.WriteHeader(401)
				return
			}
			if !strings.Contains(r.URL.Query().Get("statuses"), "CRITICAL") || !strings.Contains(r.URL.Query().Get("states"), "unhandled_problems") {
				t.Error(r.URL.RawQuery)
			}
			io.WriteString(w, `{"result":[{"type":"service","name":"Disk C","information":"plein\n  a 99%","last_status_change":"2026-11-05T08:00:00+01:00","status":{"name":"CRITICAL"},"parent":{"name":"SRV1"}},
			{"type":"host","name":"SRV2","information":"down","status":{"name":"DOWN"},"parent":null}]}`)
		default:
			w.WriteHeader(404)
		}
	})
	var s *httptest.Server
	if tls {
		s = httptest.NewTLSServer(h)
	} else {
		s = httptest.NewServer(h)
	}
	t.Cleanup(s.Close)
	return s
}

func TestCentreon(t *testing.T) {
	s := fakeCentreon(t, false)
	res, err := centreonAlerts(connReq{URL: s.URL + "/centreon/", Login: "u", Secret: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	a := res["items"].([]cnAlert)
	if len(a) != 2 || a[0].Host != "SRV1" || a[0].Service != "Disk C" || a[0].Info != "plein a 99%" || a[1].Host != "SRV2" || a[1].Service != "Host" || res["plain"] != true {
		t.Fatal(a)
	}
	if _, err := centreonAlerts(connReq{URL: s.URL + "/centreon", Login: "u", Secret: "mauvais"}); err == nil || !strings.Contains(err.Error(), "accès refusé") {
		t.Fatal(err)
	}
	if res, err := centreonAlerts(connReq{URL: s.URL + "/centreon", Secret: "TK"}); err != nil || len(res["items"].([]cnAlert)) != 2 {
		t.Fatal("jeton API", err)
	}
	for _, u := range []string{"ftp://x", "https://a:b@x", "x", "https://x?a=1"} {
		if _, err := connBase(u); err == nil {
			t.Fatal(u)
		}
	}
}

func TestCertPin(t *testing.T) {
	s := fakeCentreon(t, true)
	c := connReq{URL: s.URL + "/centreon", Login: "u", Secret: "pw"}
	_, err := centreonAlerts(c)
	var ce *connErr
	if !errors.As(err, &ce) || ce.fp == "" {
		t.Fatal("certificat inconnu accepté :", err)
	}
	sum := sha256.Sum256(s.Certificate().Raw)
	if ce.fp != hex.EncodeToString(sum[:]) {
		t.Fatal(ce.fp)
	}
	c.Pin = ce.fp
	if _, err := centreonAlerts(c); err != nil {
		t.Fatal(err)
	}
	c.Pin = strings.Repeat("0", 64)
	if _, err := centreonAlerts(c); err == nil || !strings.Contains(err.Error(), "a changé") {
		t.Fatal("empreinte fausse acceptée :", err)
	}
}

func TestNoRedirectNoProxy(t *testing.T) {
	hit := false
	o := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer o.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, o.URL, 307) }))
	defer s.Close()
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	if _, err := centreonAlerts(connReq{URL: s.URL, Login: "u", Secret: "pw"}); err == nil || !strings.Contains(err.Error(), "redirige") {
		t.Fatal(err)
	}
	if hit {
		t.Fatal("identifiants transmis à la redirection")
	}
}

func TestItop(t *testing.T) {
	var last url.Values
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		last = r.Form
		if r.URL.Path != "/itop/webservices/rest.php" || r.Form.Get("version") != "1.3" {
			w.WriteHeader(404)
			return
		}
		if r.Form.Get("auth_pwd") == "x" {
			io.WriteString(w, `{"code":1,"message":"Error: Invalid login"}`)
			return
		}
		io.WriteString(w, `{"code":0,"message":"Found: 2","objects":{"UserRequest::7":{"class":"UserRequest","key":"7","fields":{"ref":"R-000007","title":"VPN","status":"assigned","priority":"2","agent_id_friendlyname":"Louis P"}},
		"UserRequest::12":{"class":"UserRequest","key":12,"fields":{"ref":"R-000012","title":"Compte","status":"new"}}}}`)
	}))
	defer s.Close()
	res, err := itopTickets(connReq{URL: s.URL + "/itop", Login: "u", Secret: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	it := res["items"].([]itTicket)
	if len(it) != 2 || it[0].Ref != "R-000012" || it[1].Agent != "Louis P" || !strings.Contains(it[1].Link, "/itop/pages/UI.php?") || !strings.Contains(it[1].Link, "id=7") {
		t.Fatal(it)
	}
	var d map[string]string
	json.Unmarshal([]byte(last.Get("json_data")), &d)
	if d["operation"] != "core/get" || d["class"] != "UserRequest" || d["key"] != defaultOQL {
		t.Fatal(d)
	}
	if _, err := itopTickets(connReq{URL: s.URL + "/itop", Secret: "JETON"}); err != nil || last.Get("auth_token") != "JETON" || last.Has("auth_user") {
		t.Fatal(err, last)
	}
	if _, err := itopTickets(connReq{URL: s.URL + "/itop", Login: "u", Secret: "x"}); err == nil || !strings.Contains(err.Error(), "REST Services") {
		t.Fatal(err)
	}
	if _, err := itopTickets(connReq{URL: s.URL + "/itop", Login: "u", Secret: "pw", OQL: "DROP TABLE"}); err == nil {
		t.Fatal("requête invalide acceptée")
	}
}
