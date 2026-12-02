package main

// Veille : interroge des services publics non sensibles. Chaque requête suit un
// modèle fixe ; l'interface ne fournit qu'un paramètre, jamais une adresse libre,
// sauf pour les pages d'état, limitées au chemin standard de Statuspage.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var (
	reSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,60}$`)
	reRepo = regexp.MustCompile(`^[A-Za-z0-9][\w.-]{0,60}/[A-Za-z0-9][\w.-]{0,100}$`)
	zones  = map[string]bool{"Zone A": true, "Zone B": true, "Zone C": true, "Corse": true}
)

// bulletins : flux officiels, désignés par une clé et jamais par une adresse libre.
var bulletins = map[string]string{
	"certfr": "https://www.cert.ssi.gouv.fr/alerte/feed/",
	"msrc":   "https://api.msrc.microsoft.com/update-guide/rss",
}

// veilleURL construit l'adresse à interroger pour un type de donnée.
func veilleURL(kind, arg string, now time.Time) (string, error) {
	arg = strings.TrimSpace(arg)
	switch kind {
	case "cve":
		if arg == "" || len(arg) > 80 || strings.ContainsAny(arg, "\r\n") {
			return "", errors.New("mot-clé invalide")
		}
		q := url.Values{"keywordSearch": {arg}, "resultsPerPage": {"50"},
			"pubStartDate": {now.AddDate(0, 0, -30).UTC().Format("2006-01-02T15:04:05.000Z")},
			"pubEndDate":   {now.UTC().Format("2006-01-02T15:04:05.000Z")}}
		return "https://services.nvd.nist.gov/rest/json/cves/2.0?" + q.Encode(), nil
	case "cveid":
		if !reCVE.MatchString(arg) {
			return "", errors.New("identifiant CVE invalide")
		}
		return "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + arg, nil
	case "school":
		if !zones[arg] {
			return "", errors.New("zone inconnue")
		}
		q := url.Values{"limit": {"100"}, "order_by": {"start_date"},
			"where": {fmt.Sprintf(`zones="%s" and end_date>=date'%s'`, arg, now.Format("2006-01-02"))}}
		return "https://data.education.gouv.fr/api/explore/v2.1/catalog/datasets/fr-en-calendrier-scolaire/records?" + q.Encode(), nil
	case "eol":
		if !reSlug.MatchString(arg) {
			return "", errors.New("identifiant de produit invalide")
		}
		return "https://endoflife.date/api/" + arg + ".json", nil
	case "release":
		if !reRepo.MatchString(arg) || strings.Contains(arg, "..") {
			return "", errors.New("dépôt invalide, utilisez le format propriétaire/projet")
		}
		return "https://api.github.com/repos/" + arg + "/releases/latest", nil
	case "status":
		u, err := url.Parse(arg)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return "", errors.New("adresse de page d'état invalide")
		}
		return "https://" + u.Host + "/api/v2/summary.json", nil
	}
	return "", errors.New("type inconnu")
}

func registerVeille(mux *http.ServeMux, inSession func(*http.Request) bool) {
	mux.HandleFunc("/api/veille", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) || r.Method != http.MethodPost {
			http.Error(w, "refusé", 401)
			return
		}
		var c struct{ Kind, Arg string }
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
		if json.Unmarshal(b, &c) != nil {
			http.Error(w, "requête invalide", 400)
			return
		}
		if c.Kind == "bulletin" {
			src, ok := bulletins[c.Arg]
			if !ok {
				http.Error(w, "bulletin inconnu", 400)
				return
			}
			res, err := fetchFeed(r.Context(), src)
			if err != nil {
				logErr("veille", "bulletin "+c.Arg, hostOf(src), err)
				http.Error(w, err.Error(), 502)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(res)
			return
		}
		u, err := veilleURL(c.Kind, c.Arg, time.Now())
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, u, nil)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		req.Header.Set("User-Agent", "Vesper/"+appVersion)
		req.Header.Set("Accept", "application/json")
		resp, err := feedClient.Do(req)
		if err != nil {
			logErr("veille", c.Kind+" "+c.Arg, hostOf(u), err)
			http.Error(w, "le service est injoignable depuis ce poste", 502)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			logErr("veille", c.Kind+" "+c.Arg, hostOf(u), fmt.Sprintf("code HTTP %d", resp.StatusCode))
			http.Error(w, fmt.Sprintf("le service a répondu avec le code %d", resp.StatusCode), 502)
			return
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, feedMaxBody*2))
		if err != nil || !json.Valid(data) {
			logErr("veille", c.Kind+" "+c.Arg, hostOf(u), "réponse illisible")
			http.Error(w, "réponse illisible", 502)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(data)
	})
}
