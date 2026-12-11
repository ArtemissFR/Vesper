package main

// Images jointes aux lignes du journal : chaque image est chiffrée avec la clé
// du coffre et rangée dans le dossier « images » à côté du coffre.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	reImgID  = regexp.MustCompile(`^[0-9a-f]{20}$`)
	imgTypes = map[string]bool{"image/png": true, "image/jpeg": true, "image/webp": true, "image/gif": true}
)

const maxImg = 12 << 20

func imgAAD(id string) []byte { return []byte("VIMG1 " + id + "\n") }

func (v *vault) imgDir() string { return filepath.Join(v.dir, "images") }

func (v *vault) imgPath(id string) (string, bool) {
	if !reImgID.MatchString(id) {
		return "", false
	}
	return filepath.Join(v.imgDir(), id+".img"), true
}

func (v *vault) putImage(typ string, data []byte) (string, error) {
	if !imgTypes[typ] {
		return "", errors.New("format d'image non pris en charge")
	}
	v.Lock()
	defer v.Unlock()
	if v.key == nil {
		return "", errLocked
	}
	id := hex.EncodeToString(randomBytes(10))
	p, _ := v.imgPath(id)
	if err := os.MkdirAll(v.imgDir(), 0o700); err != nil {
		return "", err
	}
	plain := append([]byte(typ+"\n"), data...)
	v.dirty = true
	return id, writeAtomic(p, seal(v.key, imgAAD(id), plain))
}

func openImage(key []byte, id string, b []byte) (string, []byte, error) {
	aad := imgAAD(id)
	if !bytes.HasPrefix(b, aad) || len(b) < len(aad)+28 {
		return "", nil, errCorrupt
	}
	plain, err := open(key, aad, b[len(aad):])
	if err != nil {
		return "", nil, errCorrupt
	}
	i := bytes.IndexByte(plain, '\n')
	if i < 0 || !imgTypes[string(plain[:i])] {
		return "", nil, errCorrupt
	}
	return string(plain[:i]), plain[i+1:], nil
}

func (v *vault) getImage(id string) (string, []byte, error) {
	p, ok := v.imgPath(id)
	if !ok {
		return "", nil, os.ErrNotExist
	}
	v.Lock()
	defer v.Unlock()
	if v.key == nil {
		return "", nil, errLocked
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", nil, err
	}
	return openImage(v.key, id, b)
}

// gcImages supprime les images que plus aucune ligne n'utilise (après un jour,
// pour laisser le temps d'annuler une suppression).
func (v *vault) gcImages(keep []string) int {
	k := map[string]bool{}
	for _, id := range keep {
		k[id] = true
	}
	ents, _ := os.ReadDir(v.imgDir())
	n := 0
	for _, e := range ents {
		id := strings.TrimSuffix(e.Name(), ".img")
		if !reImgID.MatchString(id) || k[id] {
			continue
		}
		if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > 24*time.Hour {
			if os.Remove(filepath.Join(v.imgDir(), e.Name())) == nil {
				n++
			}
		}
	}
	return n
}

// reencImages rechiffre les images avec la nouvelle clé après un changement de mot de passe.
func (v *vault) reencImages(oldKey, newKey []byte) error {
	ents, _ := os.ReadDir(v.imgDir())
	var first error
	for _, e := range ents {
		id := strings.TrimSuffix(e.Name(), ".img")
		if !reImgID.MatchString(id) {
			continue
		}
		p := filepath.Join(v.imgDir(), e.Name())
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		typ, data, err := openImage(oldKey, id, b)
		if err != nil {
			if _, _, e2 := openImage(newKey, id, b); e2 == nil {
				continue
			}
			if first == nil {
				first = err
			}
			continue
		}
		if err := writeAtomic(p, seal(newKey, imgAAD(id), append([]byte(typ+"\n"), data...))); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// copyImages dépose dans le dossier de sauvegarde les images qui n'y sont pas encore.
func copyImages(src, dst string) error {
	ents, err := os.ReadDir(src)
	if err != nil {
		return nil
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".img") {
			continue
		}
		d := filepath.Join(dst, e.Name())
		si, _ := e.Info()
		if di, err := os.Stat(d); err == nil && si != nil && !si.ModTime().After(di.ModTime()) {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(src, e.Name())); err == nil {
			if err := writeAtomic(d, b); err != nil {
				return err
			}
		}
	}
	return nil
}

func registerImages(mux *http.ServeMux, v *vault, inSession func(*http.Request) bool) {
	mux.HandleFunc("/api/img", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) {
			http.Error(w, "refusé", 401)
			return
		}
		switch r.Method {
		case http.MethodPost:
			b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxImg))
			if err != nil {
				http.Error(w, "image trop lourde (12 Mo au plus)", 413)
				return
			}
			id, err := v.putImage(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]), b)
			if err != nil {
				logErr("Journal", "image", "", err)
				http.Error(w, err.Error(), 400)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{"id": id})
		case http.MethodGet:
			typ, b, err := v.getImage(r.URL.Query().Get("id"))
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", typ)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "private, max-age=3600")
			w.Write(b)
		default:
			http.Error(w, "méthode refusée", 405)
		}
	})
	mux.HandleFunc("/api/imggc", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) || r.Method != http.MethodPost {
			http.Error(w, "refusé", 401)
			return
		}
		var c struct{ Keep []string }
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
		if json.Unmarshal(b, &c) != nil {
			http.Error(w, "requête invalide", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]int{"removed": v.gcImages(c.Keep)})
	})
}
