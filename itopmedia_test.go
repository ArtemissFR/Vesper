package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestHTMLImages(t *testing.T) {
	h := `<p>Voir</p><img src="https://itop/pages/ajax.document.php?operation=download_inlineimage&amp;id=42&amp;s=ab12" width="10"><img data-img-id="43" data-img-secret="cd34" src="x"><img src="data:image/png;base64,iVBORw0KGgo="><img src="javascript:alert(1)"><img src="data:image/svg+xml;base64,PHN2Zz4=">`
	l := htmlImages(h)
	if len(l) != 3 || l[0].ID != "42" || l[0].S != "ab12" || l[1].ID != "43" || l[1].S != "cd34" || !strings.HasPrefix(l[2].Data, "data:image/png") {
		t.Fatal(l)
	}
	logs := itLogs(map[string]any{"entries": []any{map[string]any{"date": "d", "user_login": "Jean", "user_id": "7", "message_html": h}}})
	if logs[0].Text != "Voir" || len(logs[0].Imgs) != 3 || logs[0].UID != "7" {
		t.Fatalf("%+v", logs[0])
	}
	if s := imgsHTML("https://itop", []itImg{{ID: "5", S: "x9"}, {ID: "a", S: "b"}, {ID: "6", S: "<x>"}}); strings.Count(s, "<img") != 1 || !strings.Contains(s, `data-img-id="5"`) || !strings.Contains(s, "id=5&amp;s=x9") {
		t.Fatal(s)
	}
}

func TestItopMedia(t *testing.T) {
	var calls []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		var d map[string]any
		json.Unmarshal([]byte(r.Form.Get("json_data")), &d)
		calls = append(calls, d)
		switch {
		case d["class"] == "InlineImage" && d["operation"] == "core/get":
			w.Write([]byte(`{"code":0,"objects":{"InlineImage::42":{"key":"42","fields":{"contents":{"data":"QUJD","mimetype":"image/png","filename":"a.png"}}},"InlineImage::44":{"key":"44","fields":{"contents":{"data":"PHN2Zz4=","mimetype":"image/svg+xml"}}}}}`))
		case d["class"] == "Person":
			w.Write([]byte(`{"code":0,"objects":{"Person::3":{"key":"3","fields":{"picture":{"data":"QUJD","mimetype":"image/jpeg"}}},"Person::4":{"key":"4","fields":{"picture":{"data":"","mimetype":""}}}}}`))
		case d["class"] == "InlineImage" && d["operation"] == "core/create":
			w.Write([]byte(`{"code":0,"objects":{"InlineImage::90":{"key":"90","fields":{"id":"90"}}}}`))
		default:
			w.Write([]byte(`{"code":0,"objects":{}}`))
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	base := connReq{URL: "http://" + u.Host, Secret: "x"}
	c := base
	c.IDs = []int{42, 44}
	r, err := itopImages(c)
	m := r["items"].(map[string]string)
	if err != nil || m["42"] != "data:image/png;base64,QUJD" || m["44"] != "" {
		t.Fatal(r, err)
	}
	c.IDs = []int{3, 4, 5}
	r, err = itopPhotos(c)
	m = r["items"].(map[string]string)
	if err != nil || m["3"] != "data:image/jpeg;base64,QUJD" || m["4"] != "" || len(m) != 3 {
		t.Fatal(r, err)
	}
	c = base
	c.Class, c.ID, c.Act, c.Org = "UserRequest", "12", "inlineimg", 2
	c.File = &attFile{Name: "cap.png", Type: "image/png", Data: "QUJD"}
	r, err = itopAct(c)
	if err != nil || r["id"] != "90" || len(r["s"].(string)) != 20 {
		t.Fatal(r, err)
	}
	f := calls[len(calls)-1]["fields"].(map[string]any)
	if f["item_id"] != "12" || f["item_org_id"] != float64(2) || f["expire"] == nil || f["secret"] != r["s"] {
		t.Fatal(f)
	}
	c.File.Type = "image/svg+xml"
	if _, err = itopAct(c); err == nil {
		t.Fatal("svg accepté")
	}
	c.Act, c.Text, c.File = "public", "", nil
	c.Inline = []itImg{{ID: "90", S: "abc"}}
	itopAct(c)
	var upd map[string]any
	for _, x := range calls {
		if x["operation"] == "core/update" {
			upd = x
		}
	}
	msg := upd["fields"].(map[string]any)["public_log"].(map[string]any)["add_item"].(map[string]any)["message"].(string)
	if !strings.Contains(msg, `data-img-id="90"`) || !strings.Contains(msg, "/pages/ajax.document.php?operation=download_inlineimage&amp;id=90&amp;s=abc") {
		t.Fatal(msg)
	}
}
