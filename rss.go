package main

// Lecteur de flux RSS et Atom. Le serveur local récupère les flux, car la page
// ne peut pas lire d'autres sites. Seul du texte est renvoyé à l'interface.

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	feedMaxBody  = 32 << 20
	feedMaxItems = 40
	feedMaxText  = 1500
)

type feedItem struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Link  string `json:"link"`
	Date  string `json:"date"`
	Text  string `json:"text"`
}

type feedResult struct {
	Title string     `json:"title"`
	Items []feedItem `json:"items"`
}

type xmlLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
	Text string `xml:",chardata"`
}

type xmlEntry struct {
	Title     string    `xml:"title"`
	Links     []xmlLink `xml:"link"`
	GUID      string    `xml:"guid"`
	ID        string    `xml:"id"`
	PubDate   string    `xml:"pubDate"`
	DCDate    string    `xml:"http://purl.org/dc/elements/1.1/ date"`
	Updated   string    `xml:"updated"`
	Published string    `xml:"published"`
	Desc      string    `xml:"description"`
	Encoded   string    `xml:"http://purl.org/rss/1.0/modules/content/ encoded"`
	Summary   string    `xml:"summary"`
	Content   string    `xml:"content"`
}

type xmlFeed struct {
	Title   string `xml:"title"`
	Channel struct {
		Title string     `xml:"title"`
		Items []xmlEntry `xml:"item"`
	} `xml:"channel"`
	Items   []xmlEntry `xml:"item"`
	Entries []xmlEntry `xml:"entry"`
}

var (
	reBlock = regexp.MustCompile(`(?is)<(script|style)[^>]*>.*?</(script|style)>`)
	reBreak = regexp.MustCompile(`(?i)<(br|/p|/div|/li|/h[1-6])[^>]*>`)
	reTag   = regexp.MustCompile(`(?s)<[^>]*>`)
	reSpace = regexp.MustCompile(`[ \t\r\f\v]+`)
	reLines = regexp.MustCompile(`\s*\n\s*`)
)

// plainText retire le HTML : l'interface n'affiche jamais le contenu tel quel.
func plainText(s string, max int) string {
	s = reBlock.ReplaceAllString(s, "")
	s = reBreak.ReplaceAllString(s, "\n")
	s = reTag.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	s = reTag.ReplaceAllString(s, "")
	s = reSpace.ReplaceAllString(s, " ")
	s = strings.TrimSpace(reLines.ReplaceAllString(s, "\n"))
	if r := []rune(s); len(r) > max {
		s = strings.TrimSpace(string(r[:max])) + "…"
	}
	return s
}

func safeLink(s string, base *url.URL) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	if base != nil {
		u = base.ResolveReference(u)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return u.String()
}

var feedDates = []string{time.RFC1123Z, time.RFC1123, time.RFC3339, time.RFC3339Nano,
	"Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST", "2 Jan 2006 15:04:05 -0700",
	"Mon, 02 Jan 2006 15:04 -0700", "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02"}

func feedDate(s string) string {
	s = strings.TrimSpace(s)
	for _, f := range feedDates {
		if t, err := time.Parse(f, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return ""
}

func first(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// latin1 convertit les flux encore publiés en ISO-8859-1 ou Windows-1252.
func feedCharset(label string, in io.Reader) (io.Reader, error) {
	switch strings.ToLower(label) {
	case "utf-8", "utf8", "us-ascii", "":
		return in, nil
	case "iso-8859-1", "iso-8859-15", "latin1", "windows-1252":
		b, err := io.ReadAll(in)
		if err != nil {
			return nil, err
		}
		var o bytes.Buffer
		for _, c := range b {
			o.WriteRune(rune(c))
		}
		return &o, nil
	}
	return nil, fmt.Errorf("encodage %s non pris en charge", label)
}

func parseFeed(b []byte, base *url.URL) (*feedResult, error) {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = false
	d.Entity = xml.HTMLEntity
	d.CharsetReader = feedCharset
	var f xmlFeed
	if err := d.Decode(&f); err != nil {
		return nil, errors.New("ce contenu n'est pas un flux RSS ou Atom lisible")
	}
	src := f.Channel.Items
	src = append(src, f.Items...)
	src = append(src, f.Entries...)
	title := plainText(first(f.Channel.Title, f.Title), 120)
	if len(src) == 0 && title == "" {
		return nil, errors.New("ce contenu n'est pas un flux RSS ou Atom lisible")
	}
	res := &feedResult{Title: title, Items: []feedItem{}}
	for _, e := range src {
		link := ""
		for _, l := range e.Links {
			if l.Rel == "" || l.Rel == "alternate" {
				if link = strings.TrimSpace(first(l.Href, l.Text)); link != "" {
					break
				}
			}
		}
		link = safeLink(link, base)
		t := plainText(e.Title, 300)
		res.Items = append(res.Items, feedItem{
			ID:    strings.TrimSpace(first(e.GUID, e.ID, link, t)),
			Title: first(t, "Sans titre"),
			Link:  link,
			Date:  feedDate(first(e.Published, e.PubDate, e.DCDate, e.Updated)),
			Text:  plainText(first(e.Encoded, e.Content, e.Desc, e.Summary), feedMaxText),
		})
	}
	// Certains flux listent d'abord les plus anciens : on garde les plus récents.
	sort.SliceStable(res.Items, func(i, j int) bool { return res.Items[i].Date > res.Items[j].Date })
	if len(res.Items) > feedMaxItems {
		res.Items = res.Items[:feedMaxItems]
	}
	return res, nil
}

// refuseLoopback empêche un flux ou une redirection de viser ce poste lui-même.
func refuseLoopback(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return errors.New("adresse locale refusée")
	}
	return nil
}

var feedClient = &http.Client{
	Timeout: 20 * time.Second,
	Transport: &http.Transport{
		Proxy:                 feedProxy,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, Control: refuseLoopback}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	},
	CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("trop de redirections")
		}
		if r.URL.Scheme != "http" && r.URL.Scheme != "https" {
			return errors.New("redirection refusée")
		}
		return nil
	},
}

func fetchFeed(ctx context.Context, raw string) (*feedResult, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("indiquez une adresse commençant par http:// ou https://")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Vesper/"+appVersion+" (lecteur RSS)")
	req.Header.Set("Accept", "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.5")
	resp, err := feedClient.Do(req)
	if err != nil {
		return nil, errors.New("le site est injoignable depuis ce poste")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("le site a répondu avec le code %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, feedMaxBody))
	if err != nil {
		return nil, errors.New("le flux n'a pas pu être lu")
	}
	return parseFeed(b, resp.Request.URL)
}

func registerFeeds(mux *http.ServeMux, inSession func(*http.Request) bool) {
	mux.HandleFunc("/api/feed", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) || r.Method != http.MethodPost {
			http.Error(w, "refusé", 401)
			return
		}
		var c struct{ URL string }
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
		if json.Unmarshal(b, &c) != nil {
			http.Error(w, "requête invalide", 400)
			return
		}
		res, err := fetchFeed(r.Context(), c.URL)
		if err != nil {
			logErr("rss", "flux", hostOf(c.URL), err)
			http.Error(w, err.Error(), 502)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("/api/feedopen", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) || r.Method != http.MethodPost {
			http.Error(w, "refusé", 401)
			return
		}
		var c struct{ URL string }
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
		link := ""
		if json.Unmarshal(b, &c) == nil {
			link = safeLink(c.URL, nil)
		}
		if link == "" {
			http.Error(w, "adresse refusée", 400)
			return
		}
		openExternal(link)
		w.WriteHeader(204)
	})
}
