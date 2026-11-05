package main

// Lecteur de captures d'écran : liste et affiche les images d'un dossier,
// sans jamais les copier, les modifier ni les supprimer.

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

var shotTypes = map[string]string{
	".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
	".webp": "image/webp", ".gif": "image/gif", ".bmp": "image/bmp",
}

type shotInfo struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Time int64  `json:"time"`
}

var shotDir struct {
	sync.Mutex
	dir string
}

func currentShotDir() string {
	shotDir.Lock()
	defer shotDir.Unlock()
	if shotDir.dir != "" {
		return shotDir.dir
	}
	return defaultShotDir()
}

// shotPath n'accepte qu'un nom de fichier image direct du dossier choisi.
func shotPath(name string) (string, bool) {
	if name == "" || name != filepath.Base(name) || strings.ContainsAny(name, `/\:`) {
		return "", false
	}
	if _, ok := shotTypes[strings.ToLower(filepath.Ext(name))]; !ok {
		return "", false
	}
	p := filepath.Join(currentShotDir(), name)
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	return p, true
}

func listShots(dir string) ([]shotInfo, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := []shotInfo{}
	for _, e := range ents {
		if _, ok := shotTypes[strings.ToLower(filepath.Ext(e.Name()))]; !ok || !e.Type().IsRegular() {
			continue
		}
		if fi, err := e.Info(); err == nil {
			out = append(out, shotInfo{e.Name(), fi.Size(), fi.ModTime().UnixMilli()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time > out[j].Time })
	return out, nil
}

func registerShots(mux *http.ServeMux, inSession func(*http.Request) bool) {
	mux.HandleFunc("/api/shots", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) || r.Method != http.MethodPost {
			http.Error(w, "refusé", 401)
			return
		}
		var c struct{ Dir string }
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
		if json.Unmarshal(b, &c) != nil {
			http.Error(w, "requête invalide", 400)
			return
		}
		shotDir.Lock()
		shotDir.dir = strings.TrimSpace(c.Dir)
		shotDir.Unlock()
		dir := currentShotDir()
		list, err := listShots(dir)
		if list == nil {
			list = []shotInfo{}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"dir": dir, "missing": err != nil, "shots": list, "canOpen": canOpenFiles})
	})
	mux.HandleFunc("/api/shot", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) {
			http.Error(w, "refusé", 401)
			return
		}
		p, ok := shotPath(r.URL.Query().Get("n"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		f, err := os.Open(p)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", shotTypes[strings.ToLower(filepath.Ext(p))])
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "private, no-store")
		http.ServeContent(w, r, "", fi.ModTime(), f)
	})
	mux.HandleFunc("/api/shotopen", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) || r.Method != http.MethodPost {
			http.Error(w, "refusé", 401)
			return
		}
		var c struct {
			Name   string
			Folder bool
		}
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<10))
		if json.Unmarshal(b, &c) != nil {
			http.Error(w, "requête invalide", 400)
			return
		}
		p, ok := shotPath(c.Name)
		if !ok {
			http.Error(w, "image introuvable", 404)
			return
		}
		openShot(p, c.Folder)
		w.WriteHeader(204)
	})
}
