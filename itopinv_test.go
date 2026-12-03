package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestItopInventory(t *testing.T) {
	data := map[string]string{
		"Software":         `{"code":0,"objects":{"Software::1":{"key":"1","fields":{"name":"OpenSSL","vendor":"OpenSSL","version":"3.0.13","type":"Other"}},"Software::2":{"key":2,"fields":{"name":"Apache","vendor":"Apache","version":"2.4.58"}},"Software::3":{"key":"3","fields":{"name":"Inutilisé","version":"1"}}}}`,
		"SoftwareInstance": `{"code":0,"objects":{"a":{"key":"10","fields":{"software_id":"1","system_id_friendlyname":"SRV-WEB"}},"b":{"key":"11","fields":{"software_id":"1","system_id_friendlyname":"SRV-AD1"}},"c":{"key":"12","fields":{"software_id":2,"system_id_friendlyname":"SRV-WEB"}}}}`,
		"OSVersion":        `{"code":0,"objects":{"x":{"key":"7","fields":{"name":"2019","osfamily_id_friendlyname":"Windows Server"}}}}`,
		"Server":           `{"code":0,"objects":{"s1":{"key":"1","fields":{"name":"SRV-AD1","osfamily_id_friendlyname":"Windows Server","osversion_id":"7"}},"s2":{"key":"2","fields":{"name":"SRV-WEB","osfamily_id_friendlyname":"Windows Server","osversion_id":7}}}}`,
		"VirtualMachine":   `{"code":100,"message":"Error: unknown class"}`,
		"PC":               `{"code":1,"message":"Error: denied"}`,
		"IOSVersion":       `{"code":0,"objects":{"i":{"key":"4","fields":{"name":"7.2.5","brand_id_friendlyname":"Fortinet"}}}}`,
		"NetworkDevice":    `{"code":0,"objects":{"n":{"key":"9","fields":{"name":"FW-01","brand_id_friendlyname":"Fortinet","model_id_friendlyname":"FortiGate 100F","iosversion_id":"4"}}}}`,
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		var d map[string]string
		json.Unmarshal([]byte(r.Form.Get("json_data")), &d)
		if d["operation"] != "core/get" || r.Form.Get("auth_token") != "JETON" {
			t.Error(d, r.Form)
		}
		io.WriteString(w, data[d["class"]])
	}))
	defer s.Close()
	res, err := itopInventory(connReq{URL: s.URL, Secret: "JETON"})
	if err != nil {
		t.Fatal(err)
	}
	it := res["items"].([]invItem)
	b, _ := json.Marshal(it)
	j := string(b)
	for _, want := range []string{`"nom":"OpenSSL","version":"3.0.13","editeur":"OpenSSL","type":"Logiciel","lieu":"SRV-AD1, SRV-WEB","count":2`, `"nom":"Windows Server","version":"2019"`, `"lieu":"SRV-AD1, SRV-WEB"`, `"nom":"Fortinet FortiGate 100F","version":"7.2.5","editeur":"Fortinet","type":"Équipement réseau","lieu":"FW-01"`, `"nom":"Apache","version":"2.4.58"`} {
		if !strings.Contains(j, want) {
			t.Fatal(want, "\n", j)
		}
	}
	if strings.Contains(j, "Inutilisé") || len(it) != 4 {
		t.Fatal("logiciel sans installation importé", j)
	}
	notes, _ := json.Marshal(res["notes"])
	if !strings.Contains(string(notes), "PC : accès refusé") || !strings.Contains(string(notes), "VirtualMachine") {
		t.Fatal(string(notes))
	}
	data["Software"] = `{"code":1,"message":"denied"}`
	if _, err := itopInventory(connReq{URL: s.URL, Secret: "JETON"}); err == nil || !strings.Contains(err.Error(), "REST Services") {
		t.Fatal(err)
	}
}
