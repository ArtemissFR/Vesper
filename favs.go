package main

// Favoris : ouvre un site, ou lance une application ou un fichier du poste.
// La cible vient toujours de l'utilisateur déverrouillé.

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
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
