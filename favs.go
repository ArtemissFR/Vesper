package main

// Favoris : ouvre un site, ou lance une application ou un fichier du poste.
// La cible vient toujours de l'utilisateur déverrouillé.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

func openFavorite(target string) error {
	target = strings.TrimSpace(target)
	if l := safeLink(target, nil); l != "" {
		openExternal(l)
		return nil
	}
	if strings.ContainsAny(target, "\x00\r\n") || !(filepath.IsAbs(target) || strings.HasPrefix(target, `\\`)) {
		return errors.New("indiquez une adresse web ou un chemin complet")
	}
	if _, err := os.Stat(target); err != nil {
		return errors.New("ce fichier est introuvable")
	}
	return launchFile(target)
}

func registerFavs(mux *http.ServeMux, inSession func(*http.Request) bool) {
	mux.HandleFunc("/api/fav", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) || r.Method != http.MethodPost {
			http.Error(w, "refusé", 401)
			return
		}
		var c struct {
			Target string
			Pick   bool
		}
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
		if json.Unmarshal(b, &c) != nil {
			http.Error(w, "requête invalide", 400)
			return
		}
		if c.Pick {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{"path": pickFile()})
			return
		}
		if err := openFavorite(c.Target); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.WriteHeader(204)
	})
}

/* Icône d'un site : lue dans la page (balises link rel=icon) ou à /favicon.ico. */

var (
	reLinkTag = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	reAttr    = regexp.MustCompile(`(?is)([a-z-]+)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	reBase    = regexp.MustCompile(`(?is)<base\b[^>]*href\s*=\s*["']?([^"'\s>]+)`)
)

type iconCand struct {
	href  string
	score int
}

// iconCandidates liste les icônes déclarées par la page, la meilleure d'abord.
func iconCandidates(page []byte, base *url.URL) []string {
	if m := reBase.FindSubmatch(page); m != nil {
		if b, err := base.Parse(string(m[1])); err == nil {
			base = b
		}
	}
	var cs []iconCand
	for _, tag := range reLinkTag.FindAll(page, 200) {
		at := map[string]string{}
		for _, a := range reAttr.FindAllSubmatch(tag, -1) {
			at[strings.ToLower(string(a[1]))] = strings.Trim(string(a[2]), `"'`)
		}
		rel := " " + strings.ToLower(at["rel"]) + " "
		href := strings.TrimSpace(at["href"])
		if href == "" || strings.HasPrefix(href, "data:") {
			continue
		}
		sc := 0
		switch {
		case strings.Contains(rel, " apple-touch-icon"):
			sc = 300
		case strings.Contains(rel, " icon "):
			sc = 200
		default:
			continue
		}
		if sz := strings.Fields(strings.ToLower(at["sizes"])); len(sz) > 0 {
			if sz[0] == "any" {
				sc += 90
			} else if n, err := strconv.Atoi(strings.SplitN(sz[0], "x", 2)[0]); err == nil {
				if n > 192 {
					n = 192
				}
				sc += n / 2
			}
		}
		if strings.Contains(strings.ToLower(at["type"]), "svg") || strings.HasSuffix(strings.ToLower(href), ".svg") {
			sc += 60
		}
		u, err := base.Parse(href)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		cs = append(cs, iconCand{u.String(), sc})
	}
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].score > cs[j].score })
	out := []string{}
	for _, c := range cs {
		out = append(out, c.href)
	}
	if fi, err := base.Parse("/favicon.ico"); err == nil {
		out = append(out, fi.String())
	}
	return out
}

func iconGet(ctx context.Context, raw string, max int64, accept string) ([]byte, string, *url.URL, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, "", nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Vesper/"+appVersion)
	req.Header.Set("Accept", accept)
	resp, err := feedClient.Do(req)
	if err != nil {
		return nil, "", nil, errors.New("le site est injoignable depuis ce poste")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", nil, fmt.Errorf("le site a répondu avec le code %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max))
	if err != nil {
		return nil, "", nil, err
	}
	return b, resp.Header.Get("Content-Type"), resp.Request.URL, nil
}

func iconType(b []byte, ct string) string {
	ct = strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
	switch {
	case len(b) >= 8 && string(b[1:4]) == "PNG":
		return "image/png"
	case len(b) >= 4 && b[0] == 0 && b[1] == 0 && b[2] == 1 && b[3] == 0:
		return "image/x-icon"
	case len(b) >= 3 && b[0] == 0xFF && b[1] == 0xD8:
		return "image/jpeg"
	case len(b) >= 4 && string(b[:4]) == "GIF8":
		return "image/gif"
	case len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP":
		return "image/webp"
	case len(b) >= 2 && string(b[:2]) == "BM":
		return "image/bmp"
	}
	head := strings.ToLower(string(b[:min(len(b), 512)]))
	if ct == "image/svg+xml" || strings.Contains(head, "<svg") {
		return "image/svg+xml"
	}
	return ""
}

// fetchFavicon renvoie l'image d'icône du site et son type.
func fetchFavicon(ctx context.Context, raw string) ([]byte, string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, "", errors.New("l'icône ne se récupère que pour une adresse web")
	}
	cands := []string{}
	page, _, final, perr := iconGet(ctx, u.String(), 1<<20, "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5")
	if perr == nil {
		cands = iconCandidates(page, final)
	} else if fi, err := u.Parse("/favicon.ico"); err == nil {
		cands = []string{fi.String()}
	}
	seen := map[string]bool{}
	for _, c := range cands {
		if seen[c] || len(seen) >= 6 {
			continue
		}
		seen[c] = true
		b, ct, _, err := iconGet(ctx, c, 1<<20, "image/avif,image/webp,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5")
		if err != nil {
			continue
		}
		if t := iconType(b, ct); t != "" {
			return b, t, nil
		}
	}
	if perr != nil {
		return nil, "", perr
	}
	return nil, "", errors.New("aucune icône trouvée sur ce site")
}

func registerFavicon(mux *http.ServeMux, inSession func(*http.Request) bool) {
	mux.HandleFunc("/api/favicon", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) || r.Method != http.MethodPost {
			http.Error(w, "refusé", 401)
			return
		}
		var c struct{ URL string }
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
		if json.Unmarshal(b, &c) != nil {
			http.Error(w, "requête invalide", 400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		img, t, err := fetchFavicon(ctx, c.URL)
		if err != nil {
			host := c.URL
			if u, e := url.Parse(c.URL); e == nil {
				host = u.Host
			}
			logErr("Favoris", "icône du site", host, err)
			http.Error(w, err.Error(), 502)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"type": t, "data": base64.StdEncoding.EncodeToString(img)})
	})
}
