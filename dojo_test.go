package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDojo(t *testing.T) {
	var sent map[string]any
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Token KEY" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/dd/api/v2/products/":
			io.WriteString(w, `{"count":1,"results":[{"id":3,"name":"Infra"}]}`)
		case p == "/dd/api/v2/engagements/":
			if r.URL.Query().Get("product") != "3" {
				t.Error(r.URL.RawQuery)
			}
			io.WriteString(w, `{"results":[{"id":5,"name":"Veille","status":"In Progress"}]}`)
		case p == "/dd/api/v2/tests/":
			io.WriteString(w, `{"results":[{"id":9,"title":"","test_type":42,"test_type_name":"Manual Code Review"},{"id":10,"title":"CVE","test_type":{"id":7}}]}`)
		case p == "/dd/api/v2/findings/101/":
			io.WriteString(w, `{"id":101,"title":"CVE-2024-3400 - PAN-OS","severity":"Critical","active":false,"verified":true,"is_mitigated":true,"mitigated":"2026-12-01T10:00:00Z"}`)
		case p == "/dd/api/v2/findings/102/":
			io.WriteString(w, `{"id":102,"title":"Autre","severity":"High","active":true,"risk_accepted":true}`)
		case p == "/dd/api/v2/tests/9/":
			io.WriteString(w, `{"id":9,"test_type":42}`)
		case p == "/dd/api/v2/findings/" && r.Method == "GET":
			if r.URL.Query().Get("test") != "9" || r.URL.Query().Get("vulnerability_id") != "CVE-2024-3400" {
				t.Error(r.URL.RawQuery)
			}
			io.WriteString(w, `{"results":[{"id":77,"title":"Autre","active":true,"vulnerability_ids":[{"vulnerability_id":"CVE-2024-3400"}]},{"id":78,"title":"Sans rapport","vulnerability_ids":[]}]}`)
		case p == "/dd/api/v2/findings/" && r.Method == "POST":
			b, _ := io.ReadAll(r.Body)
			sent = nil
			json.Unmarshal(b, &sent)
			if sent["title"] == "" {
				w.WriteHeader(400)
				io.WriteString(w, `{"title":["This field may not be blank."]}`)
				return
			}
			w.WriteHeader(201)
			io.WriteString(w, `{"id":101}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	c := connReq{URL: s.URL + "/dd/", Secret: "KEY"}
	res, err := dojo(c)
	if err != nil || res["items"].([]ddItem)[0].Name != "Infra" {
		t.Fatal(res, err)
	}
	c.Kind, c.Parent = "engagements", 3
	if res, err = dojo(c); err != nil || res["items"].([]ddItem)[0].Name != "Veille (In Progress)" {
		t.Fatal(res, err)
	}
	c.Kind, c.Parent = "tests", 5
	res, err = dojo(c)
	it := res["items"].([]ddItem)
	if err != nil || it[0].Name != "Manual Code Review" || it[0].Type != 42 || it[1].Type != 7 {
		t.Fatal(it, err)
	}
	c.Kind, c.Test, c.CVE = "check", 9, " cve-2024-3400 "
	res, err = dojo(c)
	b, _ := json.Marshal(res)
	if err != nil || !strings.Contains(string(b), `"id":77`) || strings.Contains(string(b), `"id":78`) || !strings.Contains(string(b), "/dd/finding/77") {
		t.Fatal(string(b), err)
	}
	c.Kind = "send"
	c.Finding = &ddFinding{Title: "CVE-2024-3400 - PAN-OS", Severity: "Critical", Description: "d", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", CWE: 77, Active: true, Component: "PAN-OS", ComponentVersion: "10.2.9", PublishDate: "2024-04-12"}
	res, err = dojo(c)
	if err != nil || res["id"] != 101 || !strings.HasSuffix(res["link"].(string), "/dd/finding/101") {
		t.Fatal(res, err)
	}
	if sent["numerical_severity"] != "S0" || sent["found_by"].([]any)[0] != float64(42) || sent["cvssv3"] == nil || sent["cwe"] != float64(77) || sent["test"] != float64(9) {
		t.Fatal(sent)
	}
	if sent["publish_date"] != "2024-04-12" || sent["component_version"] != "10.2.9" {
		t.Fatal(sent)
	}
	c.Finding.PublishDate = "12/04/2024"
	if _, err = dojo(c); err == nil {
		t.Fatal("date invalide acceptée")
	}
	c.Finding.PublishDate = ""
	if v := sent["vulnerability_ids"].([]any)[0].(map[string]any)["vulnerability_id"]; v != "CVE-2024-3400" {
		t.Fatal(v)
	}
	c.Finding.CVSS, c.Finding.Severity = "pas un vecteur", "Grave"
	if _, err = dojo(c); err == nil {
		t.Fatal("gravité invalide acceptée")
	}
	c.Finding.Severity = "High"
	if _, err = dojo(c); err != nil || sent["cvssv3"] != nil {
		t.Fatal("vecteur invalide transmis", err)
	}
	c.Finding.Title = " "
	if _, err = dojo(c); err == nil {
		t.Fatal("titre vide accepté")
	}
	c.Kind, c.IDs = "status", []int{101, 102, 999}
	res, err = dojo(c)
	b, _ = json.Marshal(res)
	if err != nil || !strings.Contains(string(b), `"id":101,"found":true`) || !strings.Contains(string(b), `"mitigated":true`) || !strings.Contains(string(b), `"riskAccepted":true`) || !strings.Contains(string(b), `"id":999,"found":false`) {
		t.Fatal(string(b), err)
	}
	c.Secret = "MAUVAISE"
	c.Kind = ""
	if _, err = dojo(c); err == nil || !strings.Contains(err.Error(), "accès refusé") {
		t.Fatal(err)
	}
	if b := apiMsg([]byte(`{"title":["This field may not be blank."],"cwe":["bad"]}`)); b != "cwe : bad ; title : This field may not be blank." {
		t.Fatal(b)
	}
}

func TestCveURL(t *testing.T) {
	if u, err := veilleURL("cveid", "CVE-2024-3400", nowForTest()); err != nil || !strings.HasSuffix(u, "cveId=CVE-2024-3400") {
		t.Fatal(u, err)
	}
	for _, x := range []string{"CVE-2024-3400&x=1", "cve-2024-1", ""} {
		if _, err := veilleURL("cveid", x, nowForTest()); err == nil {
			t.Fatal(x)
		}
	}
}

func TestDojoEndpoints(t *testing.T) {
	var sent map[string]any
	linked := []float64{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/api/v2/endpoints/" && r.Method == "GET":
			if r.URL.Query().Get("product") != "3" {
				t.Error(r.URL.RawQuery)
			}
			if r.URL.Query().Get("offset") == "" {
				io.WriteString(w, `{"next":"http://x/api/v2/endpoints/?limit=500&offset=1&product=3","results":[{"id":1,"host":"fw01.lan","protocol":"https","port":443},{"id":2,"host":"srv02","port":8443,"path":"admin"}]}`)
				return
			}
			io.WriteString(w, `{"next":null,"results":[{"id":3,"host":"srv03"}]}`)
		case p == "/api/v2/endpoints/" && r.Method == "POST":
			b, _ := io.ReadAll(r.Body)
			json.Unmarshal(b, &sent)
			w.WriteHeader(201)
			io.WriteString(w, `{"id":9}`)
		case p == "/api/v2/tests/4/":
			io.WriteString(w, `{"test_type":1}`)
		case p == "/api/v2/findings/" && r.Method == "POST":
			b, _ := io.ReadAll(r.Body)
			sent = nil
			json.Unmarshal(b, &sent)
			io.WriteString(w, `{"id":50}`)
		case p == "/api/v2/findings/50/":
			io.WriteString(w, `{"id":50,"endpoints":[1]}`)
		case p == "/api/v2/endpoint_status/":
			var b map[string]any
			json.NewDecoder(r.Body).Decode(&b)
			linked = append(linked, b["endpoint"].(float64))
			io.WriteString(w, `{"id":1}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	c := connReq{URL: s.URL, Secret: "K", Kind: "endpoints", Parent: 3}
	res, err := dojo(c)
	l, _ := res["items"].([]ddEndpoint)
	if err != nil || len(l) != 3 || l[0].Label != "https://fw01.lan" || l[1].Label != "srv02:8443/admin" {
		t.Fatal(res, err)
	}
	c.Kind, c.Text = "addendpoint", "srv; rm"
	if _, err = dojo(c); err == nil {
		t.Fatal("hôte invalide accepté")
	}
	c.Text = "srv-04.lan"
	if res, err = dojo(c); err != nil || res["id"] != 9 || sent["host"] != "srv-04.lan" || sent["product"] != float64(3) {
		t.Fatal(res, sent, err)
	}
	c.Kind, c.Test, c.CVE = "send", 4, "CVE-2024-3400"
	c.Finding = &ddFinding{Title: "t", Severity: "High", Description: "d", RemediationVersion: "10.2.10", Endpoints: []int{1, 2, 0}}
	res, err = dojo(c)
	if err != nil || res["endpoints"] != 2 || sent["planned_remediation_version"] != "10.2.10" || sent["fix_version"] != "10.2.10" || sent["fix_available"] != true {
		t.Fatal(res, sent, err)
	}
	if len(linked) != 1 || linked[0] != 2 {
		t.Fatal(linked)
	}
	c.Finding.RemediationVersion, c.Finding.Endpoints = "", nil
	if _, err = dojo(c); err != nil || sent["planned_remediation_version"] != nil || sent["endpoints"] != nil {
		t.Fatal(sent, err)
	}
}
