package main

// DefectDojo (API v2) : liste des produits, engagements et tests, puis création d'un
// finding dans le test choisi. Rien n'est envoyé sans une action explicite de
// l'utilisateur, et seuls les champs prévus ci-dessous partent vers le serveur.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	reCVE  = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)
	reCVSS = regexp.MustCompile(`^CVSS:3\.[01]/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]$`)
	ddSev  = map[string]string{"Critical": "S0", "High": "S1", "Medium": "S2", "Low": "S3", "Info": "S4"}
)

type ddFinding struct {
	Title, Severity, Description, Mitigation, Impact, References string
	Component, ComponentVersion, CVSS, PublishDate               string
	CWE                                                          int
	Active, Verified                                             bool
	// Version qui corrige la faille (planned_remediation_version et fix_version).
	RemediationVersion string
	// Endpoints du produit associés au finding.
	Endpoints []int
}

var reHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.\-_]{0,250}[A-Za-z0-9])?$`)

type ddEndpoint struct {
	ID    int    `json:"id"`
	Label string `json:"label"`
	Host  string `json:"host"`
}

func ddEpLabel(proto, host, path string, port int) string {
	l := host
	if proto != "" {
		l = proto + "://" + l
	}
	if port > 0 && !((proto == "https" && port == 443) || (proto == "http" && port == 80)) {
		l += ":" + strconv.Itoa(port)
	}
	if path != "" {
		if !strings.HasPrefix(path, "/") {
			l += "/"
		}
		l += path
	}
	return cleanText(l, 300)
}

// ddEndpoints liste les endpoints d'un produit.
func ddEndpoints(c connReq) (map[string]any, error) {
	if c.Parent <= 0 {
		return nil, errors.New("produit manquant")
	}
	out := []ddEndpoint{}
	path := "endpoints/?limit=500&ordering=host&product=" + strconv.Itoa(c.Parent)
	for page := 0; page < 10 && path != ""; page++ {
		var r struct {
			Next    string `json:"next"`
			Results []struct {
				ID       int    `json:"id"`
				Host     string `json:"host"`
				Protocol string `json:"protocol"`
				Path     string `json:"path"`
				Port     int    `json:"port"`
			} `json:"results"`
		}
		if err := ddDo(c, "GET", path, nil, &r); err != nil {
			return nil, err
		}
		for _, x := range r.Results {
			out = append(out, ddEndpoint{ID: x.ID, Host: cleanText(x.Host, 255), Label: ddEpLabel(x.Protocol, x.Host, x.Path, x.Port)})
		}
		path = ""
		if i := strings.Index(r.Next, "/api/v2/"); i >= 0 {
			path = r.Next[i+len("/api/v2/"):]
		}
	}
	return map[string]any{"items": out}, nil
}

// ddAddEndpoint crée un endpoint (nom d'hôte seul) dans le produit.
func ddAddEndpoint(c connReq) (map[string]any, error) {
	h := strings.TrimSpace(c.Text)
	if c.Parent <= 0 || !reHost.MatchString(h) {
		return nil, errors.New("nom d'hôte invalide")
	}
	var r struct {
		ID int `json:"id"`
	}
	if err := ddDo(c, "POST", "endpoints/", map[string]any{"host": h, "product": c.Parent}, &r); err != nil {
		return nil, err
	}
	if r.ID <= 0 {
		return nil, errors.New("réponse inattendue de DefectDojo")
	}
	return map[string]any{"id": r.ID, "label": h, "host": h}, nil
}

func ddDo(c connReq, method, path string, body any, out any) error {
	base, err := connBase(c.URL)
	if err != nil {
		return err
	}
	if c.Secret == "" {
		return errors.New("indiquez la clé API")
	}
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, base+"/api/v2/"+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Token "+c.Secret)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return connDo(connClient(c.Pin), req, out)
}

type ddItem struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	Type int    `json:"type,omitempty"`
}

func ddTypeID(raw json.RawMessage) int {
	var n int
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var o struct {
		ID int `json:"id"`
	}
	json.Unmarshal(raw, &o)
	return o.ID
}

func ddList(c connReq) (map[string]any, error) {
	var path string
	switch c.Kind {
	case "", "products":
		path = "products/?limit=200&ordering=name"
	case "engagements":
		path = "engagements/?limit=200&ordering=-target_start&product=" + strconv.Itoa(c.Parent)
	case "tests":
		path = "tests/?limit=200&engagement=" + strconv.Itoa(c.Parent)
	default:
		return nil, errors.New("liste inconnue")
	}
	if c.Kind != "" && c.Kind != "products" && c.Parent <= 0 {
		return nil, errors.New("élément parent manquant")
	}
	var r struct {
		Results []struct {
			ID       int             `json:"id"`
			Name     string          `json:"name"`
			Title    string          `json:"title"`
			Status   string          `json:"status"`
			TypeName string          `json:"test_type_name"`
			TestType json.RawMessage `json:"test_type"`
		} `json:"results"`
	}
	if err := ddDo(c, "GET", path, nil, &r); err != nil {
		return nil, err
	}
	out := []ddItem{}
	for _, x := range r.Results {
		it := ddItem{ID: x.ID, Name: x.Name}
		if c.Kind == "tests" {
			it.Type = ddTypeID(x.TestType)
			it.Name = strings.TrimSpace(x.Title)
			if x.TypeName != "" {
				if it.Name == "" {
					it.Name = x.TypeName
				} else {
					it.Name += " (" + x.TypeName + ")"
				}
			}
			if it.Name == "" {
				it.Name = fmt.Sprintf("Test n° %d", x.ID)
			}
		}
		if c.Kind == "engagements" && x.Status != "" {
			it.Name += " (" + x.Status + ")"
		}
		it.Name = cleanText(it.Name, 150)
		out = append(out, it)
	}
	return map[string]any{"items": out}, nil
}

// ddCheck cherche un finding existant pour cette CVE dans le test choisi.
func ddCheck(c connReq) (map[string]any, error) {
	if !reCVE.MatchString(c.CVE) || c.Test <= 0 {
		return nil, errors.New("CVE ou test invalide")
	}
	base, _ := connBase(c.URL)
	q := url.Values{"test": {strconv.Itoa(c.Test)}, "vulnerability_id": {c.CVE}, "limit": {"50"}}
	var r struct {
		Results []struct {
			ID     int    `json:"id"`
			Title  string `json:"title"`
			Active bool   `json:"active"`
			Vulns  []struct {
				ID string `json:"vulnerability_id"`
			} `json:"vulnerability_ids"`
		} `json:"results"`
	}
	if err := ddDo(c, "GET", "findings/?"+q.Encode(), nil, &r); err != nil {
		return nil, err
	}
	type hit struct {
		ID     int    `json:"id"`
		Title  string `json:"title"`
		Active bool   `json:"active"`
		Link   string `json:"link"`
	}
	out := []hit{}
	for _, x := range r.Results {
		ok := strings.Contains(strings.ToUpper(x.Title), c.CVE)
		for _, v := range x.Vulns {
			ok = ok || strings.EqualFold(v.ID, c.CVE)
		}
		if ok {
			out = append(out, hit{x.ID, cleanText(x.Title, 200), x.Active, fmt.Sprintf("%s/finding/%d", base, x.ID)})
		}
	}
	return map[string]any{"items": out}, nil
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func ddSend(c connReq) (map[string]any, error) {
	f := c.Finding
	if f == nil || !reCVE.MatchString(c.CVE) || c.Test <= 0 {
		return nil, errors.New("données incomplètes")
	}
	num, ok := ddSev[f.Severity]
	if !ok {
		return nil, errors.New("gravité invalide")
	}
	if f.PublishDate != "" {
		if _, err := time.Parse("2006-01-02", f.PublishDate); err != nil {
			return nil, errors.New("date de publication invalide")
		}
	}
	if strings.TrimSpace(f.Title) == "" || strings.TrimSpace(f.Description) == "" {
		return nil, errors.New("le titre et la description sont obligatoires")
	}
	var t struct {
		TestType json.RawMessage `json:"test_type"`
	}
	if err := ddDo(c, "GET", "tests/"+strconv.Itoa(c.Test)+"/", nil, &t); err != nil {
		return nil, err
	}
	tt := ddTypeID(t.TestType)
	if tt <= 0 {
		return nil, errors.New("type du test introuvable")
	}
	p := map[string]any{
		"test": c.Test, "found_by": []int{tt}, "title": clip(f.Title, 500), "severity": f.Severity, "numerical_severity": num,
		"description": clip(f.Description, 20000), "mitigation": clip(f.Mitigation, 8000), "impact": clip(f.Impact, 8000),
		"references": clip(f.References, 8000), "component_name": clip(f.Component, 200), "component_version": clip(f.ComponentVersion, 100),
		"active": f.Active, "verified": f.Verified, "vulnerability_ids": []map[string]string{{"vulnerability_id": c.CVE}},
		"static_finding": false, "dynamic_finding": false, "tags": []string{"vesper"},
	}
	if f.PublishDate != "" {
		p["publish_date"] = f.PublishDate
	}
	if v := clip(strings.TrimSpace(f.RemediationVersion), 99); v != "" {
		p["planned_remediation_version"] = v
		p["fix_version"] = v
		p["fix_available"] = true
	}
	eps := []int{}
	for _, id := range f.Endpoints {
		if id > 0 && len(eps) < 500 {
			eps = append(eps, id)
		}
	}
	if len(eps) > 0 {
		p["endpoints"] = eps
	}
	if reCVSS.MatchString(f.CVSS) {
		p["cvssv3"] = f.CVSS
	}
	if f.CWE > 0 && f.CWE < 10000 {
		p["cwe"] = f.CWE
	}
	var r struct {
		ID int `json:"id"`
	}
	if err := ddDo(c, "POST", "findings/", p, &r); err != nil {
		return nil, err
	}
	if r.ID <= 0 {
		return nil, errors.New("réponse inattendue de DefectDojo")
	}
	base, _ := connBase(c.URL)
	out := map[string]any{"id": r.ID, "link": fmt.Sprintf("%s/finding/%d", base, r.ID)}
	if len(eps) > 0 {
		missing, err := ddLinkEndpoints(c, r.ID, eps)
		if err != nil {
			out["epErr"] = err.Error()
		}
		out["endpoints"] = len(eps) - missing
	}
	return out, nil
}

// ddLinkEndpoints vérifie que les endpoints sont rattachés au finding et
// rattache ceux qui manquent (selon la version, DefectDojo ignore le champ à la création).
func ddLinkEndpoints(c connReq, id int, eps []int) (int, error) {
	var f struct {
		Endpoints []int `json:"endpoints"`
	}
	have := map[int]bool{}
	if err := ddDo(c, "GET", "findings/"+strconv.Itoa(id)+"/", nil, &f); err == nil {
		for _, e := range f.Endpoints {
			have[e] = true
		}
	}
	missing := 0
	var last error
	for _, e := range eps {
		if have[e] {
			continue
		}
		if err := ddDo(c, "POST", "endpoint_status/", map[string]any{"endpoint": e, "finding": id}, nil); err != nil {
			missing++
			last = err
		}
	}
	if last != nil {
		return missing, fmt.Errorf("%d endpoint(s) non rattaché(s) : %v", missing, last)
	}
	return 0, nil
}

type ddState struct {
	ID          int    `json:"id"`
	Found       bool   `json:"found"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Active      bool   `json:"active"`
	Verified    bool   `json:"verified"`
	Mitigated   bool   `json:"mitigated"`
	FalseP      bool   `json:"falseP"`
	RiskAcc     bool   `json:"riskAccepted"`
	OutOfScope  bool   `json:"outOfScope"`
	Duplicate   bool   `json:"duplicate"`
	MitigatedAt string `json:"mitigatedAt"`
	Updated     string `json:"updated"`
	Link        string `json:"link"`
}

// ddStatus relit l'état des findings envoyés depuis Vesper, un par un (60 au plus).
func ddStatus(c connReq) (map[string]any, error) {
	if len(c.IDs) == 0 {
		return map[string]any{"items": []ddState{}}, nil
	}
	if len(c.IDs) > 60 {
		c.IDs = c.IDs[:60]
	}
	base, err := connBase(c.URL)
	if err != nil {
		return nil, err
	}
	if c.Secret == "" {
		return nil, errors.New("indiquez la clé API")
	}
	cl := connClient(c.Pin)
	out := []ddState{}
	for _, id := range c.IDs {
		if id <= 0 {
			continue
		}
		req, _ := http.NewRequest("GET", fmt.Sprintf("%s/api/v2/findings/%d/", base, id), nil)
		req.Header.Set("Authorization", "Token "+c.Secret)
		req.Header.Set("Accept", "application/json")
		st := ddState{ID: id, Link: fmt.Sprintf("%s/finding/%d", base, id)}
		var r struct {
			Title       string `json:"title"`
			Severity    string `json:"severity"`
			Active      bool   `json:"active"`
			Verified    bool   `json:"verified"`
			IsMitigated bool   `json:"is_mitigated"`
			FalseP      bool   `json:"false_p"`
			RiskAcc     bool   `json:"risk_accepted"`
			OutOfScope  bool   `json:"out_of_scope"`
			Duplicate   bool   `json:"duplicate"`
			Mitigated   string `json:"mitigated"`
			LastStatus  string `json:"last_status_update"`
		}
		err := connDo(cl, req, &r)
		if err != nil && strings.Contains(err.Error(), "introuvable") {
			out = append(out, st)
			continue
		}
		if err != nil {
			return nil, err
		}
		st.Found, st.Title, st.Severity = true, cleanText(r.Title, 300), r.Severity
		st.Active, st.Verified, st.Mitigated, st.FalseP, st.RiskAcc, st.OutOfScope, st.Duplicate = r.Active, r.Verified, r.IsMitigated, r.FalseP, r.RiskAcc, r.OutOfScope, r.Duplicate
		st.MitigatedAt, st.Updated = r.Mitigated, r.LastStatus
		out = append(out, st)
	}
	return map[string]any{"items": out}, nil
}

func dojo(c connReq) (map[string]any, error) {
	c.CVE = strings.ToUpper(strings.TrimSpace(c.CVE))
	switch c.Kind {
	case "status":
		return ddStatus(c)
	case "check":
		return ddCheck(c)
	case "send":
		return ddSend(c)
	case "note":
		return ddNote(c)
	case "endpoints":
		return ddEndpoints(c)
	case "addendpoint":
		return ddAddEndpoint(c)
	}
	return ddList(c)
}

// ddNote ajoute une note au finding (par exemple la référence du ticket de correction).
func ddNote(c connReq) (map[string]any, error) {
	if c.FindingID <= 0 || strings.TrimSpace(c.Text) == "" {
		return nil, errors.New("données incomplètes")
	}
	if err := ddDo(c, "POST", "findings/"+strconv.Itoa(c.FindingID)+"/notes/", map[string]any{"entry": clip(c.Text, 4000)}, nil); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}
