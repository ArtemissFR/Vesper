package main

// Centreon et iTop : lecture seule, directement entre ce poste et les serveurs de
// l'organisation, sans proxy ni service intermédiaire. Les accès viennent du coffre
// à chaque requête ; le serveur local ne conserve ni identifiant ni résultat.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type connReq struct {
	Op, URL, Login, Secret, Pin, OQL string
	Warn, Acked                      bool
	// DefectDojo
	Kind         string
	Parent, Test int
	CVE          string
	Finding      *ddFinding
	IDs          []int
	// iTop : gestion d'un ticket
	Class, ID, Act, Text, Code string
	// iTop : création d'un ticket de correction
	Org, Caller, Team, Urgency, Impact int
	Title                              string
	FindingID                          int
	Agent                              int
	File                               *attFile
	Inline                             []itImg
}

// connErr porte l'empreinte d'un certificat non reconnu.
type connErr struct {
	msg, fp string
}

func (e *connErr) Error() string { return e.msg }

func certFP(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return hex.EncodeToString(s[:])
}

// connClient n'utilise jamais de proxy et ne suit aucune redirection, pour que les
// accès ne partent que vers l'adresse saisie.
func connClient(pin string) *http.Client {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if pin = strings.ToLower(strings.TrimSpace(pin)); pin != "" {
		cfg.InsecureSkipVerify = true
		cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) > 0 {
				if s := sha256.Sum256(raw[0]); hex.EncodeToString(s[:]) == pin {
					return nil
				}
			}
			return errors.New("certificat modifié")
		}
	}
	return &http.Client{
		Timeout: 25 * time.Second,
		Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true,
			DialContext:         (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func connBase(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("adresse invalide, utilisez la forme https://serveur/chemin")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func connDo(c *http.Client, req *http.Request, out any) error {
	resp, err := c.Do(req)
	if err != nil {
		var v *tls.CertificateVerificationError
		var e *connErr = &connErr{msg: "serveur injoignable depuis ce poste"}
		switch {
		case errors.As(err, &v) && len(v.UnverifiedCertificates) > 0:
			e.msg, e.fp = "certificat non reconnu par ce poste", certFP(v.UnverifiedCertificates[0])
		case strings.Contains(err.Error(), "certificat modifié"):
			e.msg = "le certificat du serveur a changé, vérifiez-le avant de lui refaire confiance"
		case errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "Timeout"):
			e.msg = "le serveur ne répond pas"
		}
		return e
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return errors.New("accès refusé, vérifiez l'identifiant et le mot de passe")
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return errors.New("le serveur redirige ailleurs, vérifiez l'adresse (https, chemin)")
	case resp.StatusCode == 404:
		return errors.New("service introuvable, vérifiez l'adresse")
	case resp.StatusCode == 400:
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return errors.New("requête refusée par le serveur : " + apiMsg(b))
	case resp.StatusCode != 200 && resp.StatusCode != 201:
		return fmt.Errorf("le serveur a répondu %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err == nil && out != nil {
		err = json.Unmarshal(b, out)
	}
	if err != nil {
		return errors.New("réponse inattendue, vérifiez l'adresse")
	}
	return nil
}

// apiMsg résume un message d'erreur JSON du type {"champ": ["message"]}.
func apiMsg(b []byte) string {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil || len(m) == 0 {
		return cleanText(string(b), 200)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var p []string
	for _, k := range keys {
		v := m[k]
		if l, ok := v.([]any); ok && len(l) > 0 {
			v = l[0]
		}
		p = append(p, fmt.Sprintf("%s : %v", k, v))
		if len(p) == 3 {
			break
		}
	}
	return cleanText(strings.Join(p, " ; "), 300)
}

type cnAlert struct {
	Host    string `json:"host"`
	Service string `json:"service"`
	Status  string `json:"status"`
	Info    string `json:"info"`
	Since   string `json:"since"`
}

func cleanText(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func centreonAlerts(c connReq) (map[string]any, error) {
	base, err := connBase(c.URL)
	if err != nil {
		return nil, err
	}
	if c.Secret == "" {
		return nil, errors.New("indiquez le mot de passe ou le jeton")
	}
	cl, api, tok := connClient(c.Pin), base+"/api/latest", c.Secret
	if c.Login != "" {
		body, _ := json.Marshal(map[string]any{"security": map[string]any{"credentials": map[string]string{"login": c.Login, "password": c.Secret}}})
		req, _ := http.NewRequest("POST", api+"/login", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		var r struct {
			Security struct {
				Token string `json:"token"`
			} `json:"security"`
		}
		if err := connDo(cl, req, &r); err != nil {
			return nil, err
		}
		if r.Security.Token == "" {
			return nil, errors.New("réponse inattendue, vérifiez l'adresse")
		}
		tok = r.Security.Token
		defer func() {
			if q, e := http.NewRequest("GET", api+"/logout", nil); e == nil {
				q.Header.Set("X-AUTH-TOKEN", tok)
				connDo(cl, q, nil)
			}
		}()
	}
	st := []string{"CRITICAL", "DOWN"}
	if c.Warn {
		st = append(st, "WARNING", "UNKNOWN", "UNREACHABLE")
	}
	state := "unhandled_problems"
	if c.Acked {
		state = "resources_problems"
	}
	sts, _ := json.Marshal(st)
	q := url.Values{"limit": {"200"}, "statuses": {string(sts)}, "states": {`["` + state + `"]`}}
	req, _ := http.NewRequest("GET", api+"/monitoring/resources?"+q.Encode(), nil)
	req.Header.Set("X-AUTH-TOKEN", tok)
	var r struct {
		Result []struct {
			Type   string `json:"type"`
			Name   string `json:"name"`
			Info   string `json:"information"`
			Change string `json:"last_status_change"`
			Status struct {
				Name string `json:"name"`
			} `json:"status"`
			Parent *struct {
				Name string `json:"name"`
			} `json:"parent"`
		} `json:"result"`
	}
	if err := connDo(cl, req, &r); err != nil {
		return nil, err
	}
	out := []cnAlert{}
	for _, x := range r.Result {
		a := cnAlert{Host: x.Name, Service: "Host", Status: x.Status.Name, Info: cleanText(x.Info, 300), Since: x.Change}
		if x.Parent != nil && x.Parent.Name != "" {
			a.Host, a.Service = x.Parent.Name, x.Name
		}
		out = append(out, a)
	}
	return map[string]any{"items": out, "plain": strings.HasPrefix(base, "http:")}, nil
}

type itTicket struct {
	ID       string `json:"id"`
	Class    string `json:"class"`
	Ref      string `json:"ref"`
	Title    string `json:"title"`
	Status   string `json:"status"`
	Priority string `json:"priority"`
	Agent    string `json:"agent"`
	Caller   string `json:"caller"`
	Org      string `json:"org"`
	Update   string `json:"update"`
	Start    string `json:"start"`
	Team     string `json:"team"`
	AgentID  string `json:"agentId"`
	TeamID   string `json:"teamId"`
	CallerID string `json:"callerId"`
	Link     string `json:"link"`
}

var reOQL = regexp.MustCompile(`(?i)^\s*SELECT\s+([A-Za-z][A-Za-z0-9_]*)\b`)

const defaultOQL = "SELECT UserRequest WHERE status NOT IN ('resolved','closed','rejected')"

func itopTickets(c connReq) (map[string]any, error) {
	base, err := connBase(c.URL)
	if err != nil {
		return nil, err
	}
	if c.Secret == "" {
		return nil, errors.New("indiquez le mot de passe ou le jeton")
	}
	oql := strings.TrimSpace(c.OQL)
	if oql == "" {
		oql = defaultOQL
	}
	m := reOQL.FindStringSubmatch(oql)
	if m == nil || len(oql) > 2000 {
		return nil, errors.New("la requête doit commencer par SELECT suivi d'une classe")
	}
	data, _ := json.Marshal(map[string]any{"operation": "core/get", "class": m[1], "key": oql, "limit": 300,
		"output_fields": "ref,title,status,priority,agent_id_friendlyname,caller_id_friendlyname,org_id_friendlyname,last_update,start_date,team_id_friendlyname,agent_id,team_id,caller_id"})
	form := url.Values{"version": {"1.3"}, "json_data": {string(data)}}
	if c.Login != "" {
		form.Set("auth_user", c.Login)
		form.Set("auth_pwd", c.Secret)
	} else {
		form.Set("auth_token", c.Secret)
	}
	req, _ := http.NewRequest("POST", base+"/webservices/rest.php", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var r struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Objects map[string]struct {
			Class  string         `json:"class"`
			Key    any            `json:"key"`
			Fields map[string]any `json:"fields"`
		} `json:"objects"`
	}
	if err := connDo(connClient(c.Pin), req, &r); err != nil {
		return nil, err
	}
	switch r.Code {
	case 0:
	case 1:
		return nil, errors.New("accès refusé : vérifiez l'identifiant et le profil REST Services User du compte")
	default:
		return nil, errors.New("iTop a refusé la requête : " + cleanText(r.Message, 200))
	}
	out := []itTicket{}
	for _, o := range r.Objects {
		f := func(k string) string { s, _ := o.Fields[k].(string); return s }
		id := ""
		switch v := o.Key.(type) {
		case string:
			id = v
		case float64:
			id = strconv.FormatInt(int64(v), 10)
		}
		out = append(out, itTicket{ID: id, Class: o.Class, Ref: f("ref"), Title: cleanText(f("title"), 200), Status: f("status"), Priority: f("priority"),
			Agent: f("agent_id_friendlyname"), Caller: f("caller_id_friendlyname"), Org: f("org_id_friendlyname"), Update: f("last_update"), Start: f("start_date"), Team: f("team_id_friendlyname"), AgentID: idStr(o.Fields["agent_id"]), TeamID: idStr(o.Fields["team_id"]), CallerID: idStr(o.Fields["caller_id"]),
			Link: base + "/pages/UI.php?" + url.Values{"operation": {"details"}, "class": {o.Class}, "id": {id}}.Encode()})
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := strconv.Atoi(out[i].ID)
		b, _ := strconv.Atoi(out[j].ID)
		return a > b
	})
	return map[string]any{"items": out, "plain": strings.HasPrefix(base, "http:")}, nil
}

func registerConn(mux *http.ServeMux, inSession func(*http.Request) bool) {
	mux.HandleFunc("/api/conn", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) || r.Method != http.MethodPost {
			http.Error(w, "refusé", 401)
			return
		}
		var c connReq
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<20))
		if json.Unmarshal(b, &c) != nil {
			http.Error(w, "requête invalide", 400)
			return
		}
		var res map[string]any
		var err error
		switch c.Op {
		case "centreon":
			res, err = centreonAlerts(c)
		case "itop":
			res, err = itopTickets(c)
		case "itopinv":
			res, err = itopInventory(c)
		case "itopticket":
			res, err = itopTicket(c)
		case "itopact":
			res, err = itopAct(c)
		case "itopref":
			res, err = itopRef(c)
		case "itopcreate":
			res, err = itopCreate(c)
		case "itopatt":
			res, err = itopAttachments(c)
		case "itopimg":
			res, err = itopImages(c)
		case "itopphoto":
			res, err = itopPhotos(c)
		case "dojo":
			res, err = dojo(c)
		default:
			err = errors.New("opération inconnue")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err != nil {
			op := c.Kind
			if c.Act != "" {
				op = c.Act
			}
			if op == "" {
				op = "lecture"
			}
			logErr(c.Op, op, hostOf(c.URL), err)
			o := map[string]string{"error": err.Error()}
			var ce *connErr
			if errors.As(err, &ce) {
				o["fingerprint"] = ce.fp
			}
			w.WriteHeader(502)
			json.NewEncoder(w).Encode(o)
			return
		}
		json.NewEncoder(w).Encode(res)
	})
}
