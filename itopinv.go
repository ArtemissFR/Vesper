package main

// Inventaire depuis iTop : logiciels installés, systèmes des serveurs, machines
// virtuelles et postes, versions des équipements réseau. Lecture seule ; une classe
// absente ou interdite est simplement ignorée.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

type itObj struct {
	Key    string
	Fields map[string]any
}

func (o itObj) s(k string) string {
	switch v := o.Fields[k].(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatInt(int64(v), 10)
	}
	return ""
}

// itopGet lance une requête core/get. Le code 1 signale un accès refusé.
func itopGet(c connReq, cl *http.Client, base, class, oql, fields string) ([]itObj, int, error) {
	data, _ := json.Marshal(map[string]string{"operation": "core/get", "class": class, "key": oql, "output_fields": fields})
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
			Key    any            `json:"key"`
			Fields map[string]any `json:"fields"`
		} `json:"objects"`
	}
	if err := connDo(cl, req, &r); err != nil {
		return nil, -1, err
	}
	if r.Code != 0 {
		return nil, r.Code, errors.New(cleanText(r.Message, 200))
	}
	out := []itObj{}
	for _, o := range r.Objects {
		k := ""
		switch v := o.Key.(type) {
		case string:
			k = v
		case float64:
			k = strconv.FormatInt(int64(v), 10)
		}
		out = append(out, itObj{k, o.Fields})
	}
	return out, 0, nil
}

type invItem struct {
	Key     string `json:"key"`
	Nom     string `json:"nom"`
	Version string `json:"version"`
	Editeur string `json:"editeur"`
	Type    string `json:"type"`
	Lieu    string `json:"lieu"`
	Count   int    `json:"count"`
}

func hostsList(h []string) string {
	sort.Strings(h)
	if len(h) > 8 {
		return strings.Join(h[:8], ", ") + fmt.Sprintf(" et %d autres", len(h)-8)
	}
	return strings.Join(h, ", ")
}

func itopInventory(c connReq) (map[string]any, error) {
	base, err := connBase(c.URL)
	if err != nil {
		return nil, err
	}
	if c.Secret == "" {
		return nil, errors.New("indiquez le mot de passe ou le jeton")
	}
	cl := connClient(c.Pin)
	var notes []string
	get := func(class, oql, fields string) []itObj {
		o, code, err := itopGet(c, cl, base, class, oql, fields)
		if err != nil {
			if code == 1 {
				notes = append(notes, class+" : accès refusé")
			} else if code == -1 {
				notes = append(notes, class+" : "+err.Error())
			} else {
				notes = append(notes, class+" : classe absente ou non lisible")
			}
			return nil
		}
		return o
	}
	// Le premier appel vérifie la connexion : une erreur réseau ou d'accès arrête tout.
	soft, code, err := itopGet(c, cl, base, "Software", "SELECT Software", "name,vendor,version,type")
	if err != nil && (code == -1 || code == 1) {
		if code == 1 {
			return nil, errors.New("accès refusé : vérifiez l'identifiant et le profil REST Services User du compte")
		}
		return nil, err
	}
	if err != nil {
		notes = append(notes, "Software : classe absente ou non lisible")
	}
	agg := map[string]*invItem{}
	hosts := map[string][]string{}
	add := func(kind, nom, ver, ed, typ, host string) {
		nom, ver = strings.TrimSpace(nom), strings.TrimSpace(ver)
		if nom == "" {
			return
		}
		k := kind + ":" + strings.ToLower(nom) + "|" + strings.ToLower(ver)
		it := agg[k]
		if it == nil {
			it = &invItem{Key: "itop:" + k, Nom: cleanText(nom, 120), Version: cleanText(ver, 60), Editeur: cleanText(ed, 80), Type: typ}
			agg[k] = it
		}
		it.Count++
		if host != "" {
			hosts[k] = append(hosts[k], cleanText(host, 80))
		}
	}
	// Logiciels : modèle du catalogue, et serveurs qui l'hébergent.
	byID := map[string]itObj{}
	for _, s := range soft {
		byID[s.Key] = s
	}
	inst := get("SoftwareInstance", "SELECT SoftwareInstance WHERE status != 'inactive'", "software_id,system_id_friendlyname")
	used := map[string]bool{}
	for _, i := range inst {
		s, ok := byID[i.s("software_id")]
		if !ok {
			continue
		}
		used[s.Key] = true
		add("sw", s.s("name"), s.s("version"), s.s("vendor"), "Logiciel", i.s("system_id_friendlyname"))
	}
	if inst == nil {
		for _, s := range soft {
			add("sw", s.s("name"), s.s("version"), s.s("vendor"), "Logiciel", "")
		}
	}
	// Systèmes d'exploitation : versions du référentiel, puis machines qui les utilisent.
	osv := map[string]itObj{}
	for _, v := range get("OSVersion", "SELECT OSVersion", "name,osfamily_id_friendlyname") {
		osv[v.Key] = v
	}
	for _, class := range []string{"Server", "VirtualMachine", "PC"} {
		for _, m := range get(class, "SELECT "+class+" WHERE status != 'obsolete'", "name,osfamily_id_friendlyname,osversion_id") {
			v, ok := osv[m.s("osversion_id")]
			fam := m.s("osfamily_id_friendlyname")
			if !ok && fam == "" {
				continue
			}
			ver := ""
			if ok {
				ver = v.s("name")
			}
			add("os", fam, ver, "", "Système", m.s("name"))
		}
	}
	// Équipements réseau : version du système de l'équipement.
	iosv := map[string]itObj{}
	for _, v := range get("IOSVersion", "SELECT IOSVersion", "name,brand_id_friendlyname") {
		iosv[v.Key] = v
	}
	for _, d := range get("NetworkDevice", "SELECT NetworkDevice WHERE status != 'obsolete'", "name,brand_id_friendlyname,model_id_friendlyname,iosversion_id") {
		v, ok := iosv[d.s("iosversion_id")]
		if !ok {
			continue
		}
		brand := d.s("brand_id_friendlyname")
		nom := strings.TrimSpace(brand + " " + d.s("model_id_friendlyname"))
		add("net", nom, v.s("name"), brand, "Équipement réseau", d.s("name"))
	}
	out := []invItem{}
	for k, it := range agg {
		h := hosts[k]
		seen := map[string]bool{}
		var u []string
		for _, x := range h {
			if !seen[x] {
				seen[x] = true
				u = append(u, x)
			}
		}
		it.Lieu = hostsList(u)
		out = append(out, *it)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return strings.ToLower(out[i].Nom) < strings.ToLower(out[j].Nom)
	})
	if len(out) > 500 {
		out = out[:500]
		notes = append(notes, "liste limitée à 500 éléments")
	}
	return map[string]any{"items": out, "notes": notes}, nil
}
