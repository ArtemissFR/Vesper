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
	Date string  `json:"date"`
	User string  `json:"user"`
	UID  string  `json:"uid,omitempty"`
	Text string  `json:"text"`
	Imgs []itImg `json:"imgs,omitempty"`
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
		l := itLog{Date: g("date"), User: g("user_login"), UID: idStr(x["user_id"]), Imgs: htmlImages(t)}
		if len(l.Imgs) > 0 {
			t = reImgTag.ReplaceAllString(t, "")
		}
		l.Text = htmlText(t, 20000)
		out = append(out, l)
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

const ticketFields = "ref,title,description,status,priority,urgency,impact,caller_id_friendlyname,agent_id_friendlyname,team_id_friendlyname,org_id_friendlyname,org_id,agent_id,team_id,caller_id,service_id_friendlyname,start_date,last_update,resolution_date,solution,resolution_code,pending_reason,public_log,private_log"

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
			"description": htmlText(reImgTag.ReplaceAllString(g("description"), ""), 30000), "descImgs": htmlImages(g("description")), "status": g("status"), "priority": g("priority"),
			"urgency": g("urgency"), "impact": g("impact"),
			"caller": g("caller_id_friendlyname"), "agent": g("agent_id_friendlyname"), "team": g("team_id_friendlyname"),
			"org": g("org_id_friendlyname"), "service": g("service_id_friendlyname"),
			"orgId": g("org_id"), "agentId": g("agent_id"), "teamId": g("team_id"), "callerId": g("caller_id"),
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
		if text == "" && len(c.Inline) == 0 {
			return nil, errors.New("le message est vide")
		}
		base, _ := connBase(c.URL)
		msg := imgsHTML(base, c.Inline)
		if text != "" {
			msg = textHTML(text) + msg
		}
		data = map[string]any{"operation": "core/update", "comment": "Vesper", "class": class, "key": id, "output_fields": "status",
			"fields": map[string]any{c.Act + "_log": map[string]any{"add_item": map[string]any{"message": msg, "format": "html"}}}}
	case "inlineimg":
		im, err := itopInlineImage(c, class, id)
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": im.ID, "s": im.S}, nil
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
	case "assign", "reassign":
		if c.Team <= 0 || c.Agent <= 0 {
			return nil, errors.New("choisissez l'équipe et l'agent")
		}
		f := map[string]any{"team_id": c.Team, "agent_id": c.Agent}
		r, err := itopPost(c, stim("ev_"+c.Act, f))
		if err != nil && c.Act == "assign" {
			// Ticket déjà affecté : la transition s'appelle alors ev_reassign.
			_, err = itopPost(c, stim("ev_reassign", f))
		}
		_ = r
		if err != nil {
			return nil, err
		}
		return itopTicket(c)
	case "update":
		f := map[string]any{}
		if t := cleanText(c.Title, 250); t != "" {
			f["title"] = t
		}
		if c.Urgency >= 1 && c.Urgency <= 4 {
			f["urgency"] = strconv.Itoa(c.Urgency)
		}
		if c.Impact >= 1 && c.Impact <= 3 {
			f["impact"] = strconv.Itoa(c.Impact)
		}
		if len(f) == 0 {
			return nil, errors.New("rien à modifier")
		}
		data = map[string]any{"operation": "core/update", "comment": "Vesper", "class": class, "key": id, "fields": f, "output_fields": "status"}
	case "attach":
		if c.File == nil || c.File.Data == "" || strings.TrimSpace(c.File.Name) == "" {
			return nil, errors.New("fichier manquant")
		}
		if len(c.File.Data) > 14<<20 {
			return nil, errors.New("fichier trop lourd (10 Mo au plus)")
		}
		mt := c.File.Type
		if mt == "" {
			mt = "application/octet-stream"
		}
		f := map[string]any{"item_class": class, "item_id": id, "expire": farExpire(), "contents": map[string]any{"data": c.File.Data, "filename": cleanText(c.File.Name, 200), "mimetype": mt}}
		if c.Org > 0 {
			f["item_org_id"] = c.Org
		}
		data = map[string]any{"operation": "core/create", "comment": "Vesper", "class": "Attachment", "fields": f, "output_fields": "id"}
	case "close":
		data = stim("ev_close", map[string]any{})
	default:
		return nil, errors.New("action inconnue")
	}
	if _, err := itopPost(c, data); err != nil {
		if c.Act == "attach" && strings.Contains(err.Error(), "item_org_id") {
			delete(data["fields"].(map[string]any), "item_org_id")
			if _, err2 := itopPost(c, data); err2 == nil {
				return itopTicket(c)
			}
		}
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

/* Création d'un ticket de correction (demande ou changement) et listes utiles au formulaire. */

var reCreateClass = regexp.MustCompile(`^(UserRequest|Incident|NormalChange|RoutineChange)$`)

func oqlQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

type itRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Sub  string `json:"sub,omitempty"`
	Org  string `json:"org,omitempty"`
}

func itopList(c connReq, class, oql, fields string, mk func(id string, g func(string) string) itRef) ([]itRef, error) {
	r, err := itopPost(c, map[string]any{"operation": "core/get", "class": class, "key": oql, "output_fields": fields, "limit": 200})
	if err != nil {
		return nil, err
	}
	out := []itRef{}
	objs, _ := r["objects"].(map[string]any)
	for _, o := range objs {
		ob, _ := o.(map[string]any)
		f, _ := ob["fields"].(map[string]any)
		id := ""
		switch v := ob["key"].(type) {
		case string:
			id = v
		case float64:
			id = strconv.FormatInt(int64(v), 10)
		}
		g := func(k string) string {
			switch v := f[k].(type) {
			case string:
				return v
			case float64:
				return strconv.FormatInt(int64(v), 10)
			}
			return ""
		}
		out = append(out, mk(id, g))
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

// itopRef : Kind = orgs, teams ou persons (Text = recherche).
func itopRef(c connReq) (map[string]any, error) {
	var l []itRef
	var err error
	switch c.Kind {
	case "orgs":
		l, err = itopList(c, "Organization", "SELECT Organization WHERE status = 'active'", "name", func(id string, g func(string) string) itRef {
			return itRef{ID: id, Name: g("name")}
		})
	case "teams":
		l, err = itopList(c, "Team", "SELECT Team WHERE status = 'active'", "name,org_id_friendlyname", func(id string, g func(string) string) itRef {
			return itRef{ID: id, Name: g("name"), Sub: g("org_id_friendlyname")}
		})
	case "agents":
		if c.Team <= 0 {
			return map[string]any{"items": []itRef{}}, nil
		}
		l, err = itopList(c, "Person", "SELECT Person AS p JOIN lnkPersonToTeam AS l ON l.person_id = p.id WHERE l.team_id = "+strconv.Itoa(c.Team),
			"first_name,name,email", func(id string, g func(string) string) itRef {
				return itRef{ID: id, Name: strings.TrimSpace(g("first_name") + " " + g("name")), Sub: g("email")}
			})
	case "persons":
		q := strings.TrimSpace(c.Text)
		if len([]rune(q)) < 2 {
			return map[string]any{"items": []itRef{}}, nil
		}
		like := oqlQuote("%" + clip(q, 60) + "%")
		l, err = itopList(c, "Person", "SELECT Person WHERE status = 'active' AND (name LIKE "+like+" OR first_name LIKE "+like+" OR email LIKE "+like+")",
			"first_name,name,email,org_id,org_id_friendlyname", func(id string, g func(string) string) itRef {
				return itRef{ID: id, Name: strings.TrimSpace(g("first_name") + " " + g("name")), Sub: g("email"), Org: g("org_id")}
			})
		if len(l) > 25 {
			l = l[:25]
		}
	default:
		return nil, errors.New("liste inconnue")
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": l}, nil
}

func itopCreate(c connReq) (map[string]any, error) {
	if !reCreateClass.MatchString(c.Class) {
		return nil, errors.New("type de ticket non pris en charge")
	}
	title := cleanText(c.Title, 250)
	if title == "" || strings.TrimSpace(c.Text) == "" {
		return nil, errors.New("le titre et la description sont obligatoires")
	}
	if c.Org <= 0 {
		return nil, errors.New("choisissez l'organisation")
	}
	f := map[string]any{"org_id": c.Org, "title": title, "description": textHTML(clip(c.Text, 30000))}
	if c.Caller > 0 {
		f["caller_id"] = c.Caller
	} else if c.Class == "UserRequest" || c.Class == "Incident" {
		return nil, errors.New("choisissez le demandeur")
	}
	if c.Team > 0 {
		f["team_id"] = c.Team
	}
	if c.Class == "UserRequest" || c.Class == "Incident" {
		if c.Agent > 0 {
			f["agent_id"] = c.Agent
		}
		if c.Urgency >= 1 && c.Urgency <= 4 {
			f["urgency"] = strconv.Itoa(c.Urgency)
		}
		if c.Impact >= 1 && c.Impact <= 3 {
			f["impact"] = strconv.Itoa(c.Impact)
		}
		f["origin"] = "monitoring"
	}
	r, err := itopPost(c, map[string]any{"operation": "core/create", "comment": "Vesper", "class": c.Class, "fields": f, "output_fields": "ref"})
	if err != nil && strings.Contains(err.Error(), "origin") {
		delete(f, "origin")
		r, err = itopPost(c, map[string]any{"operation": "core/create", "comment": "Vesper", "class": c.Class, "fields": f, "output_fields": "ref"})
	}
	if err != nil {
		return nil, err
	}
	objs, _ := r["objects"].(map[string]any)
	for _, o := range objs {
		ob, _ := o.(map[string]any)
		fl, _ := ob["fields"].(map[string]any)
		id := ""
		switch v := ob["key"].(type) {
		case string:
			id = v
		case float64:
			id = strconv.FormatInt(int64(v), 10)
		}
		ref, _ := fl["ref"].(string)
		base, _ := connBase(c.URL)
		return map[string]any{"class": c.Class, "id": id, "ref": ref,
			"link": base + "/pages/UI.php?" + url.Values{"operation": {"details"}, "class": {c.Class}, "id": {id}}.Encode()}, nil
	}
	return nil, errors.New("réponse inattendue d'iTop")
}

type attFile struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Data string `json:"data"` // base64
}

func idStr(v any) string {
	switch x := v.(type) {
	case string:
		if x == "0" {
			return ""
		}
		return x
	case float64:
		if x == 0 {
			return ""
		}
		return strconv.FormatInt(int64(x), 10)
	}
	return ""
}

// itopAttachments liste les pièces jointes d'un ticket ; avec ID d'une pièce
// (Code), renvoie son contenu.
func itopAttachments(c connReq) (map[string]any, error) {
	class, id, err := ticketKey(c)
	if err != nil {
		return nil, err
	}
	oql := "SELECT Attachment WHERE item_class = " + oqlQuote(class) + " AND item_id = " + id
	if c.Code != "" {
		if _, err := strconv.Atoi(c.Code); err != nil {
			return nil, errors.New("pièce jointe invalide")
		}
		oql += " AND id = " + c.Code
	}
	r, err := itopPost(c, map[string]any{"operation": "core/get", "class": "Attachment", "key": oql, "output_fields": "contents"})
	if err != nil {
		return nil, err
	}
	type att struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Type string `json:"type"`
		Size int    `json:"size"`
		Data string `json:"data,omitempty"`
	}
	out := []att{}
	objs, _ := r["objects"].(map[string]any)
	for _, o := range objs {
		ob, _ := o.(map[string]any)
		f, _ := ob["fields"].(map[string]any)
		ct, _ := f["contents"].(map[string]any)
		d, _ := ct["data"].(string)
		n, _ := ct["filename"].(string)
		mt, _ := ct["mimetype"].(string)
		a := att{ID: idStr(ob["key"]), Name: cleanText(n, 200), Type: mt, Size: len(d) * 3 / 4}
		if c.Code != "" {
			a.Data = d
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return map[string]any{"items": out}, nil
}
