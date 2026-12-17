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

func TestItopCreate(t *testing.T) {
	var last map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		json.Unmarshal([]byte(r.Form.Get("json_data")), &last)
		switch last["operation"] {
		case "core/create":
			w.Write([]byte(`{"code":0,"objects":{"UserRequest::55":{"key":"55","fields":{"ref":"R-000055"}}}}`))
		default:
			w.Write([]byte(`{"code":0,"objects":{"Person::3":{"key":"3","fields":{"first_name":"Jean","name":"Dupont","email":"j@x","org_id":"2"}}}}`))
		}
	}))
	defer srv.Close()
	c := connReq{URL: srv.URL, Secret: "x", Class: "UserRequest", Org: 2, Caller: 3, Urgency: 1, Impact: 2, Title: "Appliquer le correctif CVE-2026-1", Text: "Finding : https://dd/finding/5"}
	r, err := itopCreate(c)
	if err != nil || r["ref"] != "R-000055" || r["id"] != "55" {
		t.Fatal(r, err)
	}
	f := last["fields"].(map[string]any)
	if f["org_id"] != float64(2) || f["caller_id"] != float64(3) || f["urgency"] != "1" || !strings.Contains(f["description"].(string), "https://dd/finding/5") {
		t.Fatal(f)
	}
	c.Class = "Person"
	if _, err := itopCreate(c); err == nil {
		t.Fatal("classe acceptée")
	}
	c.Kind, c.Text = "persons", "Jean d'Arc"
	l, err := itopRef(c)
	if err != nil || l["items"].([]itRef)[0].Name != "Jean Dupont" || !strings.Contains(last["key"].(string), `Jean d\'Arc`) {
		t.Fatal(l, err, last["key"])
	}
}

func TestItopAssignAttach(t *testing.T) {
	var ops []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		var m map[string]any
		json.Unmarshal([]byte(r.Form.Get("json_data")), &m)
		ops = append(ops, m)
		switch {
		case m["stimulus"] == "ev_assign":
			w.Write([]byte(`{"code":100,"message":"Invalid stimulus: 'ev_assign' on the object UserRequest in state 'assigned'"}`))
		case m["operation"] == "core/get" && m["class"] == "Attachment":
			w.Write([]byte(`{"code":0,"objects":{"Attachment::4":{"key":"4","fields":{"contents":{"data":"aGVsbG8=","filename":"log.txt","mimetype":"text/plain"}}}}}`))
		case m["operation"] == "core/get":
			w.Write([]byte(`{"code":0,"objects":{"UserRequest::12":{"key":"12","fields":{"ref":"R-000012","status":"assigned","agent_id":"8","team_id":"7"}}}}`))
		default:
			w.Write([]byte(`{"code":0,"objects":{}}`))
		}
	}))
	defer srv.Close()
	c := connReq{URL: srv.URL, Secret: "x", Class: "UserRequest", ID: "12", Act: "assign", Team: 7, Agent: 8}
	r, err := itopAct(c)
	if err != nil || r["agentId"] != "8" {
		t.Fatal(r, err)
	}
	if ops[1]["stimulus"] != "ev_reassign" {
		t.Fatal("pas de repli sur ev_reassign", ops[1])
	}
	ops = nil
	c.Act, c.Org, c.File = "attach", 2, &attFile{Name: "log.txt", Type: "text/plain", Data: "aGVsbG8="}
	if _, err := itopAct(c); err != nil || ops[0]["class"] != "Attachment" {
		t.Fatal(err, ops)
	}
	l, err := itopAttachments(c)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(l)
	if !strings.Contains(string(b), `"name":"log.txt"`) || strings.Contains(string(b), "aGVsbG8") {
		t.Fatal(string(b))
	}
}
