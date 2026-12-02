package main

// Journal des erreurs : un fichier texte local, à côté du coffre, qui garde la trace
// des échecs de connexion et de service pour faciliter le diagnostic. Il ne contient
// que la date, le module, l'opération, le serveur (sans chemin) et le message : ni
// identifiant, ni mot de passe, ni jeton, ni contenu du coffre.

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const errLogMax = 512 << 10

var (
	errMu   sync.Mutex
	errPath string
	errNow  = time.Now
	// Formes de secrets à masquer si jamais un message en contenait.
	reSecret = regexp.MustCompile(`(?i)(AIza[0-9A-Za-z_\-]{20,}|gh[pousr]_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}|ya29\.[0-9A-Za-z_\-.]+|1//[0-9A-Za-z_\-]{20,}|(bearer|token|key|password|pwd|secret|auth_token|auth_pwd)[=: ]+[^\s,;&]+)`)
	reCtl    = regexp.MustCompile(`[\x00-\x1f\x7f|]+`)
	errMods  = map[string]bool{"gemini": true, "github": true, "cve": true}
)

func initErrLog(dir string) { errPath = filepath.Join(dir, "vesper-errors.log") }

func logClean(s string, n int) string {
	s = reSecret.ReplaceAllString(s, "[masqué]")
	s = strings.TrimSpace(reCtl.ReplaceAllString(s, " "))
	return cleanText(s, n)
}

// hostOf ne garde que le nom du serveur d'une adresse.
func hostOf(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Hostname()
}

func logErr(module, op, target string, err any) {
	if errPath == "" || err == nil {
		return
	}
	msg := ""
	switch v := err.(type) {
	case error:
		msg = v.Error()
	case string:
		msg = v
	}
	if msg == "" {
		return
	}
	line := strings.Join([]string{errNow().Format("2006-01-02 15:04:05"), logClean(module, 30), logClean(op, 60), logClean(target, 120), logClean(msg, 400)}, " | ")
	errMu.Lock()
	defer errMu.Unlock()
	if fi, e := os.Stat(errPath); e == nil && fi.Size() > errLogMax {
		l := errLines()
		if len(l) > 300 {
			l = l[len(l)-300:]
		}
		os.WriteFile(errPath, []byte(strings.Join(l, "\n")+"\n"), 0o600)
	}
	f, e := os.OpenFile(errPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if e != nil {
		return
	}
	f.WriteString(line + "\n")
	f.Close()
}

func errLines() []string {
	f, err := os.Open(errPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var l []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		if t := strings.TrimSpace(sc.Text()); t != "" {
			l = append(l, t)
		}
	}
	return l
}

type errEntry struct {
	At, Module, Op, Target, Msg string
}

func registerErrLog(mux *http.ServeMux, inSession func(*http.Request) bool) {
	mux.HandleFunc("/api/errlog", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) {
			http.Error(w, "refusé", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodGet {
			errMu.Lock()
			l := errLines()
			errMu.Unlock()
			total := len(l)
			if len(l) > 200 {
				l = l[len(l)-200:]
			}
			out := []errEntry{}
			for i := len(l) - 1; i >= 0; i-- {
				p := strings.SplitN(l[i], " | ", 5)
				for len(p) < 5 {
					p = append(p, "")
				}
				out = append(out, errEntry{p[0], p[1], p[2], p[3], p[4]})
			}
			json.NewEncoder(w).Encode(map[string]any{"items": out, "total": total, "path": errPath, "canOpen": canOpenFiles})
			return
		}
		var c struct{ Op, Module, Action, Msg string }
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
		if r.Method != http.MethodPost || json.Unmarshal(b, &c) != nil {
			http.Error(w, "requête invalide", 400)
			return
		}
		switch c.Op {
		case "add":
			if !errMods[c.Module] {
				http.Error(w, "module inconnu", 400)
				return
			}
			logErr(c.Module, c.Action, "", c.Msg)
		case "clear":
			errMu.Lock()
			os.Remove(errPath)
			errMu.Unlock()
		case "open":
			if _, err := os.Stat(errPath); err == nil {
				openShot(errPath, true)
			}
		default:
			http.Error(w, "opération inconnue", 400)
			return
		}
		w.Write([]byte(`{"ok":true}`))
	})
}
