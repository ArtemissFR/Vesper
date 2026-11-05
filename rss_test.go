package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseRSS(t *testing.T) {
	b := []byte(`<?xml version="1.0" encoding="UTF-8"?><rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel><title>Sécurité &amp; alertes</title>
<item><title><![CDATA[Faille <b>critique</b>]]></title><link>/a/1</link><guid>g1</guid><pubDate>Thu, 05 Nov 2026 10:00:00 +0100</pubDate><content:encoded><![CDATA[<p>Bonjour</p><script>alert(1)</script><img src=x onerror=y>Fin &lt;b&gt;]]></content:encoded></item>
<item><title>Lien dangereux</title><link>javascript:alert(1)</link><description>x</description></item></channel></rss>`)
	base, _ := http.NewRequest("GET", "https://exemple.fr/flux", nil)
	f, err := parseFeed(b, base.URL)
	if err != nil {
		t.Fatal(err)
	}
	if f.Title != "Sécurité & alertes" || len(f.Items) != 2 {
		t.Fatal(f)
	}
	i := f.Items[0]
	if i.Title != "Faille critique" || i.Link != "https://exemple.fr/a/1" || i.ID != "g1" || i.Date != "2026-11-05T09:00:00Z" {
		t.Fatalf("%+v", i)
	}
	if strings.ContainsAny(i.Text, "<>") && !strings.Contains(i.Text, "Fin") || strings.Contains(i.Text, "alert") || strings.Contains(i.Text, "onerror") {
		t.Fatal(i.Text)
	}
	if f.Items[1].Link != "" {
		t.Fatal("lien javascript accepté")
	}
}

func TestParseAtomAndLatin1(t *testing.T) {
	a := []byte(`<feed xmlns="http://www.w3.org/2005/Atom"><title>Blog</title><entry><title type="html">Un &amp;amp; deux</title><id>tag:1</id><link rel="self" href="https://x.fr/self"/><link rel="alternate" href="https://x.fr/art"/><updated>2026-11-05T08:00:00Z</updated><summary>Résumé</summary></entry></feed>`)
	f, err := parseFeed(a, nil)
	if err != nil || f.Title != "Blog" || len(f.Items) != 1 {
		t.Fatal(err, f)
	}
	if f.Items[0].Link != "https://x.fr/art" || f.Items[0].Text != "Résumé" || f.Items[0].Date == "" {
		t.Fatalf("%+v", f.Items[0])
	}
	l := append([]byte(`<?xml version="1.0" encoding="ISO-8859-1"?><rss><channel><title>Caf`), 0xE9)
	l = append(l, []byte(`</title><item><title>x</title></item></channel></rss>`)...)
	if f, err = parseFeed(l, nil); err != nil || f.Title != "Café" {
		t.Fatal(err, f)
	}
	if _, err := parseFeed([]byte("<html><body>page</body></html>"), nil); err == nil {
		t.Fatal("page web acceptée")
	}
	big := "<rss><channel><title>t</title>" + strings.Repeat("<item><title>a</title></item>", 100) + "</channel></rss>"
	if f, _ = parseFeed([]byte(big), nil); len(f.Items) != feedMaxItems {
		t.Fatal(len(f.Items))
	}
}

func TestFetchLimits(t *testing.T) {
	if _, err := fetchFeed(context.Background(), "file:///etc/passwd"); err == nil {
		t.Fatal("schéma file accepté")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<rss><channel><title>t</title></channel></rss>"))
	}))
	defer srv.Close()
	if _, err := fetchFeed(context.Background(), srv.URL); err == nil {
		t.Fatal("adresse locale acceptée")
	}
	if err := refuseLoopback("tcp", net.JoinHostPort("127.0.0.1", "80"), nil); err == nil {
		t.Fatal("127.0.0.1 accepté")
	}
	if err := refuseLoopback("tcp", net.JoinHostPort("192.0.2.1", "80"), nil); err != nil {
		t.Fatal(err)
	}
}

func TestNewestFirst(t *testing.T) {
	var b strings.Builder
	b.WriteString("<rss><channel><title>t</title>")
	for d := 1; d <= 28; d++ {
		for m := 1; m <= 2; m++ {
			b.WriteString(fmt.Sprintf("<item><title>a</title><pubDate>2026-%02d-%02d</pubDate></item>", m, d))
		}
	}
	b.WriteString("</channel></rss>")
	f, err := parseFeed([]byte(b.String()), nil)
	if err != nil || len(f.Items) != feedMaxItems || !strings.HasPrefix(f.Items[0].Date, "2026-02-28") {
		t.Fatal(err, f.Items[0])
	}
}
