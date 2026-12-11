package main

// Gestion d'un ticket iTop depuis Vesper : lecture détaillée (description,
// échanges publics, notes internes) et actions (message au demandeur, note
// interne, mise en attente, résolution, réouverture, clôture).

import (
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	reTicketClass = regexp.MustCompile(`^(UserRequest|Incident|Problem|Change|NormalChange|RoutineChange|EmergencyChange)$`)
	reBlockTag    = regexp.MustCompile(`(?i)<\s*(br|/p|/div|/li|/tr|/h[1-6])\b[^>]*>`)
	reImgTag      = regexp.MustCompile(`(?i)<img\b[^>]*>`)
	reAnyTag      = regexp.MustCompile(`(?s)<[^>]*>`)
	reManyNL      = regexp.MustCompile(`\n{3,}`)
)

// htmlText convertit le HTML d'iTop en texte brut lisible.
func htmlText(s string, max int) string {
	s = reBlockTag.ReplaceAllString(s, "\n")
	s = reImgTag.ReplaceAllString(s, "[image]")
	s = html.UnescapeString(reAnyTag.ReplaceAllString(s, ""))
	s = strings.ReplaceAll(s, " ", " ")
	lines := strings.Split(strings.ReplaceAll(s, "\r", ""), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(strings.Join(strings.Fields(l), " "))
	}
	s = strings.TrimSpace(reManyNL.ReplaceAllString(strings.Join(lines, "\n"), "\n\n"))
	if r := []rune(s); len(r) > max {
		s = string(r[:max]) + "…"
	}
	return s
}

func itopPost(c connReq, data map[string]any) (map[string]any, error) {
	base, err := connBase(c.URL)
	if err != nil {
		return nil, err
	}
	if c.Secret == "" {
		return nil, errors.New("indiquez le mot de passe ou le jeton")
	}
	j, _ := json.Marshal(data)
	form := url.Values{"version": {"1.3"}, "json_data": {string(j)}}
	if c.Login != "" {
		form.Set("auth_user", c.Login)
		form.Set("auth_pwd", c.Secret)
	} else {
		form.Set("auth_token", c.Secret)
	}
	req, _ := http.NewRequest("POST", base+"/webservices/rest.php", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var r map[string]any
	if err := connDo(connClient(c.Pin), req, &r); err != nil {
		return nil, err
	}
	code, _ := r["code"].(float64)
	msg, _ := r["message"].(string)
	switch int(code) {
	case 0:
		return r, nil
	case 1:
		return nil, errors.New("accès refusé : vérifiez l'identifiant et le profil REST Services User du compte")
	default:
		m := cleanText(msg, 300)
		if strings.Contains(strings.ToLower(m), "not allowed") || strings.Contains(strings.ToLower(m), "rights") {
			m += " (le compte iTop doit avoir un profil qui autorise cette action, par exemple Support Agent)"
		}
		return nil, errors.New("iTop a refusé : " + m)
	}
}

type itLog struct {
	Date string `json:"date"`
	User string `json:"user"`
	Text string `json:"text"`
}

func itLogs(v any) []itLog {
	out := []itLog{}
	m, _ := v.(map[string]any)
	ents, _ := m["entries"].([]any)
	for _, e := range ents {
		x, _ := e.(map[string]any)
		g := func(k string) string { s, _ := x[k].(string); return s }
		t := g("message_html")
		if t == "" {
			t = g("message")
		}
		out = append(out, itLog{Date: g("date"), User: g("user_login"), Text: htmlText(t, 20000)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Date < out[j].Date })
	return out
}

func ticketKey(c connReq) (string, string, error) {
	if !reTicketClass.MatchString(c.Class) {
		return "", "", errors.New("type de ticket non pris en charge")
	}
	if _, err := strconv.Atoi(c.ID); err != nil {
		return "", "", errors.New("identifiant de ticket invalide")
	}
	return c.Class, c.ID, nil
}

const ticketFields = "ref,title,description,status,priority,urgency,impact,caller_id_friendlyname,agent_id_friendlyname,team_id_friendlyname,org_id_friendlyname,service_id_friendlyname,start_date,last_update,resolution_date,solution,resolution_code,pending_reason,public_log,private_log"

func itopTicket(c connReq) (map[string]any, error) {
	class, id, err := ticketKey(c)
	if err != nil {
		return nil, err
	}
	r, err := itopPost(c, map[string]any{"operation": "core/get", "class": class, "key": id, "output_fields": ticketFields})
	if err != nil && strings.Contains(err.Error(), "pending_reason") {
		r, err = itopPost(c, map[string]any{"operation": "core/get", "class": class, "key": id, "output_fields": strings.Replace(ticketFields, ",pending_reason", "", 1)})
	}
	if err != nil {
		return nil, err
	}
	objs, _ := r["objects"].(map[string]any)
	for _, o := range objs {
		ob, _ := o.(map[string]any)
		f, _ := ob["fields"].(map[string]any)
		g := func(k string) string {
			switch v := f[k].(type) {
			case string:
				return v
			case float64:
				return strconv.FormatInt(int64(v), 10)
			}
			return ""
		}
		base, _ := connBase(c.URL)
		return map[string]any{
			"class": class, "id": id, "ref": g("ref"), "title": cleanText(g("title"), 300),
			"description": htmlText(g("description"), 30000), "status": g("status"), "priority": g("priority"),
			"urgency": g("urgency"), "impact": g("impact"),
			"caller": g("caller_id_friendlyname"), "agent": g("agent_id_friendlyname"), "team": g("team_id_friendlyname"),
			"org": g("org_id_friendlyname"), "service": g("service_id_friendlyname"),
			"start": g("start_date"), "update": g("last_update"), "resolved": g("resolution_date"),
			"solution": htmlText(g("solution"), 10000), "rescode": g("resolution_code"), "pending": htmlText(g("pending_reason"), 2000),
			"public": itLogs(f["public_log"]), "private": itLogs(f["private_log"]),
			"link": base + "/pages/UI.php?" + url.Values{"operation": {"details"}, "class": {class}, "id": {id}}.Encode(),
		}, nil
	}
	return nil, errors.New("ticket introuvable dans iTop")
}

// textHTML met un texte saisi dans Vesper au format HTML des journaux iTop.
func textHTML(s string) string {
	parts := strings.Split(strings.ReplaceAll(strings.TrimSpace(s), "\r", ""), "\n")
	for i, p := range parts {
		parts[i] = html.EscapeString(p)
	}
	return "<p>" + strings.Join(parts, "<br>") + "</p>"
}

func itopAct(c connReq) (map[string]any, error) {
	class, id, err := ticketKey(c)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(c.Text)
	if len(text) > 20000 {
		return nil, errors.New("texte trop long")
	}
	stim := func(s string, fields map[string]any) map[string]any {
		return map[string]any{"operation": "core/apply_stimulus", "comment": "Vesper", "class": class, "key": id,
			"stimulus": s, "fields": fields, "output_fields": "status"}
	}
	var data map[string]any
	switch c.Act {
	case "public", "private":
		if text == "" {
			return nil, errors.New("le message est vide")
		}
		data = map[string]any{"operation": "core/update", "comment": "Vesper", "class": class, "key": id, "output_fields": "status",
			"fields": map[string]any{c.Act + "_log": map[string]any{"add_item": map[string]any{"message": textHTML(text), "format": "html"}}}}
	case "resolve":
		if text == "" {
			return nil, errors.New("décrivez la solution")
		}
		f := map[string]any{"solution": textHTML(text)}
		if c.Code != "" {
			f["resolution_code"] = c.Code
		}
		data = stim("ev_resolve", f)
	case "pending":
		f := map[string]any{}
		if text != "" {
			f["pending_reason"] = textHTML(text)
		}
		data = stim("ev_pending", f)
	case "reopen":
		data = stim("ev_reopen", map[string]any{})
	case "close":
		data = stim("ev_close", map[string]any{})
	default:
		return nil, errors.New("action inconnue")
	}
	if _, err := itopPost(c, data); err != nil {
		// Messages joints à une action : le journal reste noté même si le format HTML est refusé.
		if (c.Act == "public" || c.Act == "private") && strings.Contains(err.Error(), "format") {
			data["fields"] = map[string]any{c.Act + "_log": text}
			if _, err2 := itopPost(c, data); err2 == nil {
				return itopTicket(c)
			}
		}
		return nil, err
	}
	return itopTicket(c)
}
