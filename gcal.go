package main

// Google Agenda : connexion OAuth pour application de bureau (PKCE et redirection
// locale), en lecture seule. Les identifiants et le jeton restent dans le coffre.
// Le serveur ne garde ni jeton ni évènement : il les reçoit à chaque requête.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const gScope = "https://www.googleapis.com/auth/calendar.readonly"

var (
	gAuthURL   = "https://accounts.google.com/o/oauth2/v2/auth"
	gTokenURL  = "https://oauth2.googleapis.com/token"
	gRevokeURL = "https://oauth2.googleapis.com/revoke"
	gAPI       = "https://www.googleapis.com/calendar/v3"
	gClient    = feedClient
	errGReauth = errors.New("reconnexion nécessaire")
)

type gFlow struct {
	id, secret, verifier, nonce, redirect string
	srv                                   *http.Server
	timer                                 *time.Timer
	status, refresh, err                  string
}

var (
	gMu  sync.Mutex
	gCur *gFlow
)

func gRandom() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func gStop(f *gFlow) {
	if f.timer != nil {
		f.timer.Stop()
	}
	if f.srv != nil {
		go f.srv.Close()
	}
}

// gStart ouvre le port de retour et renvoie l'adresse de connexion Google.
func gStart(id, secret string) (string, error) {
	id, secret = strings.TrimSpace(id), strings.TrimSpace(secret)
	if !strings.HasSuffix(id, ".apps.googleusercontent.com") || len(id) > 200 || len(secret) > 200 || secret == "" {
		return "", errors.New("identifiant client ou code secret invalide")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", errors.New("impossible d'ouvrir le port de retour")
	}
	f := &gFlow{id: id, secret: secret, verifier: gRandom(), nonce: gRandom(), status: "wait",
		redirect: fmt.Sprintf("http://127.0.0.1:%d/", l.Addr().(*net.TCPAddr).Port)}
	f.srv = &http.Server{Handler: http.HandlerFunc(f.callback), ReadHeaderTimeout: 10 * time.Second}
	gMu.Lock()
	if gCur != nil {
		gStop(gCur)
	}
	gCur = f
	f.timer = time.AfterFunc(5*time.Minute, func() {
		gMu.Lock()
		defer gMu.Unlock()
		gStop(f)
		if gCur == f {
			if f.status == "wait" {
				f.status, f.err = "error", "délai de connexion dépassé"
				logErr("google", "connexion", "accounts.google.com", f.err)
			}
			f.refresh = ""
		}
	})
	gMu.Unlock()
	go f.srv.Serve(l)
	sum := sha256.Sum256([]byte(f.verifier))
	q := url.Values{"client_id": {id}, "redirect_uri": {f.redirect}, "response_type": {"code"}, "scope": {gScope},
		"access_type": {"offline"}, "prompt": {"consent"}, "state": {f.nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	return gAuthURL + "?" + q.Encode(), nil
}

func (f *gFlow) callback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	q := r.URL.Query()
	if r.URL.Path != "/" || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(f.nonce)) != 1 {
		http.Error(w, "requête refusée", 403)
		return
	}
	msg, status, refresh, fail := "Connexion réussie. Vous pouvez fermer cette page et revenir à Vesper.", "ok", "", ""
	if q.Get("error") != "" || q.Get("code") == "" {
		fail = "connexion annulée"
	} else {
		tok, err := gToken(url.Values{"client_id": {f.id}, "client_secret": {f.secret}, "code": {q.Get("code")},
			"code_verifier": {f.verifier}, "grant_type": {"authorization_code"}, "redirect_uri": {f.redirect}})
		switch {
		case err != nil:
			fail = "Google a refusé la connexion, vérifiez l'identifiant et le code secret"
		case tok.Refresh == "":
			fail = "Google n'a pas fourni de jeton durable"
		}
		refresh = tok.Refresh
	}
	if fail != "" {
		logErr("google", "connexion", "accounts.google.com", fail)
		status, msg, refresh = "error", "La connexion a échoué. Revenez à Vesper.", ""
	}
	gMu.Lock()
	if gCur == f {
		f.status, f.refresh, f.err = status, refresh, fail
	}
	gStop(f)
	gMu.Unlock()
	fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><title>Vesper</title><p style="font:18px system-ui;margin:3em;text-align:center">%s</p>`, msg)
}

// gPoll donne l'état de la connexion. Le jeton n'est remis qu'une fois.
func gPoll() map[string]string {
	gMu.Lock()
	defer gMu.Unlock()
	if gCur == nil {
		return map[string]string{"status": "none"}
	}
	f := gCur
	o := map[string]string{"status": f.status, "refresh": f.refresh, "error": f.err}
	if f.status != "wait" {
		gCur = nil
	}
	return o
}

type gTok struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Err     string `json:"error"`
}

func gToken(form url.Values) (gTok, error) {
	var t gTok
	resp, err := gClient.PostForm(gTokenURL, form)
	if err != nil {
		return t, errors.New("Google est injoignable")
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	json.Unmarshal(b, &t)
	if t.Err == "invalid_grant" {
		return t, errGReauth
	}
	if resp.StatusCode != 200 || t.Access == "" {
		return t, errors.New("Google a refusé la demande de jeton")
	}
	return t, nil
}

func gGet(tok, u string, out any) error {
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := gClient.Do(req)
	if err != nil {
		return errors.New("Google est injoignable")
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 {
		return errGReauth
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("Google Agenda a répondu %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out)
}

type gEvent struct {
	Title    string `json:"title"`
	Start    string `json:"start"`
	End      string `json:"end"`
	AllDay   bool   `json:"allDay"`
	Cal      string `json:"cal"`
	Color    string `json:"color"`
	Link     string `json:"link"`
	Location string `json:"location"`
}

type gWhen struct {
	Date     string `json:"date"`
	DateTime string `json:"dateTime"`
}

// gEvents lit les agendas affichés par l'utilisateur sur la période demandée.
func gEvents(id, secret, refresh, from, to string) (map[string]any, error) {
	a, e1 := time.Parse(time.RFC3339, from)
	b, e2 := time.Parse(time.RFC3339, to)
	if e1 != nil || e2 != nil || !b.After(a) || b.Sub(a) > 70*24*time.Hour {
		return nil, errors.New("période invalide")
	}
	if id == "" || secret == "" || refresh == "" {
		return nil, errGReauth
	}
	t, err := gToken(url.Values{"client_id": {id}, "client_secret": {secret}, "refresh_token": {refresh}, "grant_type": {"refresh_token"}})
	if err != nil {
		return nil, err
	}
	var cals struct {
		Items []struct {
			ID      string `json:"id"`
			Summary string `json:"summary"`
			Over    string `json:"summaryOverride"`
			Color   string `json:"backgroundColor"`
			Primary bool   `json:"primary"`
			Sel     bool   `json:"selected"`
		} `json:"items"`
	}
	if err := gGet(t.Access, gAPI+"/users/me/calendarList?maxResults=50", &cals); err != nil {
		return nil, err
	}
	out, account, partial := []gEvent{}, "", false
	for _, c := range cals.Items {
		if c.Primary {
			account = c.ID
		}
		if !c.Sel && !c.Primary {
			continue
		}
		name := c.Summary
		if c.Over != "" {
			name = c.Over
		}
		q := url.Values{"singleEvents": {"true"}, "orderBy": {"startTime"}, "maxResults": {"250"},
			"timeMin": {a.Format(time.RFC3339)}, "timeMax": {b.Format(time.RFC3339)}}
		var r struct {
			Next  string `json:"nextPageToken"`
			Items []struct {
				Summary, Location, EventType string
				HTMLLink                     string `json:"htmlLink"`
				Start, End                   gWhen
				Attendees                    []struct {
					Self bool   `json:"self"`
					RS   string `json:"responseStatus"`
				}
			} `json:"items"`
		}
		if err := gGet(t.Access, gAPI+"/calendars/"+url.PathEscape(c.ID)+"/events?"+q.Encode(), &r); err != nil {
			if err == errGReauth {
				return nil, err
			}
			partial = true
			continue
		}
		partial = partial || r.Next != ""
	next:
		for _, e := range r.Items {
			if e.EventType == "workingLocation" {
				continue
			}
			for _, x := range e.Attendees {
				if x.Self && x.RS == "declined" {
					continue next
				}
			}
			title := strings.TrimSpace(e.Summary)
			if title == "" {
				title = "Sans titre"
			}
			ev := gEvent{Title: title, Cal: name, Color: c.Color, Location: e.Location, Link: safeLink(e.HTMLLink, nil)}
			if e.Start.DateTime != "" {
				ev.Start, ev.End = e.Start.DateTime, e.End.DateTime
			} else {
				ev.Start, ev.End, ev.AllDay = e.Start.Date, e.End.Date, true
			}
			out = append(out, ev)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return map[string]any{"events": out, "account": account, "partial": partial}, nil
}

func registerGcal(mux *http.ServeMux, inSession func(*http.Request) bool) {
	mux.HandleFunc("/api/gcal", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) || r.Method != http.MethodPost {
			http.Error(w, "refusé", 401)
			return
		}
		var c struct{ Op, ID, Secret, Refresh, From, To string }
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
		if json.Unmarshal(b, &c) != nil {
			http.Error(w, "requête invalide", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		var res any
		var err error
		switch c.Op {
		case "start":
			var u string
			if u, err = gStart(c.ID, c.Secret); err == nil {
				openExternal(u)
				res = map[string]string{"url": u}
			}
		case "poll":
			res = gPoll()
		case "events":
			res, err = gEvents(c.ID, c.Secret, c.Refresh, c.From, c.To)
		case "revoke":
			if resp, e := gClient.PostForm(gRevokeURL, url.Values{"token": {c.Refresh}}); e == nil {
				resp.Body.Close()
			}
			res = map[string]bool{"ok": true}
		default:
			err = errors.New("opération inconnue")
		}
		if err != nil {
			logErr("google", c.Op, "googleapis.com", err)
		}
		if err == errGReauth {
			w.WriteHeader(409)
			json.NewEncoder(w).Encode(map[string]string{"error": "Reconnectez votre compte Google."})
			return
		}
		if err != nil {
			w.WriteHeader(502)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(res)
	})
}
