package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestIconCandidates(t *testing.T) {
	base, _ := url.Parse("https://ex.test/app/index.html")
	page := []byte(`<html><head><link rel="stylesheet" href="a.css"><link rel='shortcut icon' href='/fav.ico'>
<LINK REL="icon" type="image/png" sizes="32x32" href="img/i32.png"><link rel="apple-touch-icon" sizes="180x180" href="//cdn.ex.test/t.png"></head>`)
	got := iconCandidates(page, base)
	want := []string{"https://cdn.ex.test/t.png", "https://ex.test/app/img/i32.png", "https://ex.test/fav.ico", "https://ex.test/favicon.ico"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%d : %s au lieu de %s", i, got[i], want[i])
		}
	}
}

func TestFetchFavicon(t *testing.T) {
	png := []byte("\x89PNG\r\n\x1a\nxxxx")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Write([]byte(`<link rel="icon" href="/missing.png"><link rel="icon" href="/ok.png" sizes="64x64">`))
		case "/ok.png":
			w.Write(png)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := feedClient
	feedClient = srv.Client()
	defer func() { feedClient = old }()
	b, ty, err := fetchFavicon(context.Background(), srv.URL+"/")
	if err != nil || ty != "image/png" || string(b) != string(png) {
		t.Fatal(ty, err)
	}
	if _, _, err := fetchFavicon(context.Background(), "file:///c:/x"); err == nil {
		t.Fatal("schéma file accepté")
	}
}
