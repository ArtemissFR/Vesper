package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestHTMLText(t *testing.T) {
	got := htmlText(`<p>Bonjour&nbsp;Jean,</p><p>Le <b>VPN</b> fonctionne.<br>Merci</p><img src="x">`, 500)
	if got != "Bonjour Jean,\nLe VPN fonctionne.\nMerci\n[image]" {
		t.Fatalf("%q", got)
	}
}

func TestItopAct(t *testing.T) {
	var last map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		json.Unmarshal([]byte(r.Form.Get("json_data")), &last)
		if last["operation"] == "core/get" {
			w.Write([]byte(`{"code":0,"objects":{"UserRequest::12":{"key":"12","fields":{"ref":"R-000012","title":"VPN","status":"resolved","description":"<p>Ne marche pas</p>","public_log":{"entries":[{"date":"2026-12-10 10:00:00","user_login":"Jean Dupont","message_html":"<p>Bonjour</p>"}]},"private_log":{"entries":[]}}}}}`))
			return
		}
		if last["stimulus"] == "ev_resolve" {
			f := last["fields"].(map[string]any)
			if !strings.Contains(f["solution"].(string), "&lt;ok&gt;") || f["resolution_code"] != "assistance" {
				t.Errorf("champs %v", f)
			}
		}
		w.Write([]byte(`{"code":0,"objects":{}}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	c := connReq{URL: "http://" + u.Host, Secret: "x", Class: "UserRequest", ID: "12", Act: "resolve", Text: "Réglé <ok>", Code: "assistance"}
	r, err := itopAct(c)
	if err != nil || r["status"] != "resolved" || r["description"] != "Ne marche pas" {
		t.Fatal(r, err)
	}
	if p := r["public"].([]itLog); len(p) != 1 || p[0].Text != "Bonjour" {
		t.Fatal(p)
	}
	c.Class = "Person"
	if _, err := itopAct(c); err == nil {
		t.Fatal("classe acceptée")
	}
	c.Class, c.Act, c.Text = "UserRequest", "public", "  "
	if _, err := itopAct(c); err == nil {
		t.Fatal("message vide accepté")
	}
}
