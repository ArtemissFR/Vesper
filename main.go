// Vesper : petit serveur local (127.0.0.1) qui sert l'interface et
// enregistre les données dans un fichier JSON, affichée dans une fenêtre Edge/Chrome.
package main

import (
	"bytes"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed app.html
var page []byte

const (
	port      = "47613"
	addr      = "127.0.0.1:" + port
	appURL    = "http://" + addr + "/"
	signature = "vesper"
)

// dataDir privilégie le dossier de l'exe, sinon le profil utilisateur.
// La version installée (fichier installed.flag) garde toujours ses données
// dans le profil ; la version portable les garde à côté de l'exécutable.
func dataDir() (string, error) {
	var tries []string
	if exe, err := os.Executable(); err == nil {
		if _, err := os.Stat(filepath.Join(filepath.Dir(exe), "installed.flag")); err != nil {
			tries = append(tries, filepath.Dir(exe))
		}
	}
	if d, err := os.UserConfigDir(); err == nil {
		tries = append(tries, filepath.Join(d, "Vesper"))
	}
	for _, d := range tries {
		if os.MkdirAll(d, 0o700) != nil {
			continue
		}
		if f, err := os.CreateTemp(d, ".test*"); err == nil {
			f.Close()
			os.Remove(f.Name())
			return d, nil
		}
	}
	return "", fmt.Errorf("aucun dossier accessible en écriture")
}

func browserPaths() []string {
	var roots []string
	for _, e := range []string{"ProgramFiles(x86)", "ProgramFiles", "LocalAppData"} {
		if v := os.Getenv(e); v != "" {
			roots = append(roots, v)
		}
	}
	var out []string
	for _, rel := range []string{`Microsoft\Edge\Application\msedge.exe`, `Google\Chrome\Application\chrome.exe`} {
		for _, r := range roots {
			out = append(out, filepath.Join(r, rel))
		}
	}
	return out
}

// openWindow ouvre une fenêtre sans barre d'adresse, dans un profil dédié.
func openWindow(dir string) {
	if os.Getenv("JOURNAL_NO_BROWSER") != "" {
		return
	}
	profile := filepath.Join(dir, ".fenetre")
	if d, err := os.UserCacheDir(); err == nil {
		profile = filepath.Join(d, "Vesper", "fenetre")
	}
	for _, p := range browserPaths() {
		if _, err := os.Stat(p); err == nil {
			cmd := exec.Command(p, "--app="+appURL, "--user-data-dir="+profile, "--lang=fr-FR",
				"--no-first-run", "--no-default-browser-check", "--disable-save-password-bubble", "--window-size=1280,860")
			if cmd.Start() == nil {
				go cmd.Wait()
				return
			}
		}
	}
	if runtime.GOOS == "windows" {
		exec.Command("rundll32", "url.dll,FileProtocolHandler", appURL).Start()
	}
}

func alreadyRunning() bool {
	c := http.Client{Timeout: 800 * time.Millisecond}
	r, err := c.Get(appURL + "health")
	if err != nil {
		return false
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 64))
	return string(b) == signature
}

const appVersion = "1.3.0"

// buildDate est renseignée à la compilation.
var buildDate = ""

var nativeFailed func()

func main() {
	dir, err := dataDir()
	if err != nil {
		fatal("Vesper ne peut pas enregistrer ses données : " + err.Error())
	}
	initErrLog(dir)
	if alreadyRunning() {
		if !focusExisting() {
			openWindow(dir)
		}
		return
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fatal("Le port local " + port + " est déjà utilisé par une autre application.")
	}

	token := hex.EncodeToString(randomBytes(24))
	migrateVault(dir)
	vlt := &vault{dir: dir}
	mode := "Portable"
	if exe, err := os.Executable(); err == nil {
		if _, err := os.Stat(filepath.Join(filepath.Dir(exe), "installed.flag")); err == nil {
			mode = "Installée"
		}
	}
	cfg, _ := json.Marshal(map[string]string{"token": token, "file": vlt.path(), "version": appVersion, "built": buildDate, "mode": mode, "go": runtime.Version(), "desktop": fmt.Sprint(canOpenFiles)})
	html := bytes.Replace(page, []byte("<!--DESK-->"), []byte("<script>window.DESK="+string(cfg)+";document.documentElement.classList.add('locked')</script>"), 1)

	// Délai d'arrêt : long tant qu'une fenêtre est censée être ouverte,
	// court quand la fenêtre signale sa fermeture.
	var mu sync.Mutex
	deadline := time.Now().Add(90 * time.Second)
	touch := func(d time.Duration) {
		mu.Lock()
		deadline = time.Now().Add(d)
		mu.Unlock()
	}
	watchIdle := func() {
		for range time.Tick(time.Second) {
			mu.Lock()
			over := time.Now().After(deadline)
			mu.Unlock()
			if over {
				vlt.pushIfDirty(0)
				os.Exit(0)
			}
		}
	}

	param := func(r *http.Request, h, q string) string {
		if v := r.Header.Get(h); v != "" {
			return v
		}
		return r.URL.Query().Get(q)
	}
	authed := func(r *http.Request) bool {
		return subtle.ConstantTimeCompare([]byte(param(r, "X-Token", "t")), []byte(token)) == 1
	}
	inSession := func(r *http.Request) bool { return authed(r) && vlt.validSession(param(r, "X-Session", "s")) }
	type creds struct{ Password, Current, Next string }
	readCreds := func(w http.ResponseWriter, r *http.Request) (c creds, ok bool) {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
		if r.Method != http.MethodPost || err != nil || json.Unmarshal(b, &c) != nil {
			http.Error(w, "requête invalide", 400)
			return c, false
		}
		return c, true
	}
	sendSession := func(w http.ResponseWriter, s string) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"session": s})
	}
	fail := func(w http.ResponseWriter, err error) {
		code := 500
		if errors.Is(err, errBadPassword) {
			time.Sleep(700 * time.Millisecond)
			code = 401
		} else if errors.Is(err, errWeak) {
			code = 400
		}
		http.Error(w, err.Error(), code)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, signature) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self' https://generativelanguage.googleapis.com https://api.github.com; img-src 'self' data: blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Write(html)
	})
	mux.HandleFunc("/api/ping", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "refusé", 403)
			return
		}
		touch(150 * time.Second)
		if s := r.Header.Get("X-Session"); s != "" && !vlt.validSession(s) {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(204)
	})
	// Notifications Windows : affichage et lecture du dernier clic.
	mux.HandleFunc("/api/notify", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || r.Method != http.MethodPost {
			http.Error(w, "refusé", 403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("op") == "click" {
			json.NewEncoder(w).Encode(map[string]string{"tag": notifyClicked()})
			return
		}
		var c struct {
			Title, Text, Tag, Sound string
			Volume                  int
		}
		if r.URL.Query().Get("op") == "sound" {
			b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<10))
			json.Unmarshal(b, &c)
			json.NewEncoder(w).Encode(map[string]bool{"native": playSound(c.Sound, c.Volume)})
			return
		}
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
		if json.Unmarshal(b, &c) != nil || strings.TrimSpace(c.Title) == "" {
			http.Error(w, "requête invalide", 400)
			return
		}
		if c.Sound == "" {
			c.Sound = "system"
		}
		json.NewEncoder(w).Encode(map[string]bool{"native": notifySend(c.Title, c.Text, c.Tag, c.Sound, c.Volume)})
	})
	// Plein écran de la fenêtre Vesper (fenêtre native seulement).
	mux.HandleFunc("/api/window", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "refusé", 403)
			return
		}
		op := r.URL.Query().Get("op")
		if op != "on" && op != "off" && op != "toggle" {
			op = "get"
		}
		native, full := windowFullscreen(op)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"native": native, "full": full})
	})
	mux.HandleFunc("/api/bye", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "refusé", 403)
			return
		}
		touch(6 * time.Second)
		w.WriteHeader(204)
	})
	// Erreurs de l'interface au démarrage, avant tout déverrouillage.
	mux.HandleFunc("/api/bootlog", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || r.Method != http.MethodPost {
			http.Error(w, "refusé", 403)
			return
		}
		var c struct{ Msg string }
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
		if json.Unmarshal(b, &c) == nil && c.Msg != "" {
			logErr("démarrage", "interface", "", c.Msg)
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "refusé", 403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"exists": vlt.exists(), "legacy": !vlt.exists() && hasLegacy(dir)})
	})
	mux.HandleFunc("/api/setup", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "refusé", 403)
			return
		}
		c, ok := readCreds(w, r)
		if !ok {
			return
		}
		s, err := vlt.create(c.Password)
		if err != nil {
			fail(w, err)
			return
		}
		sendSession(w, s)
	})
	mux.HandleFunc("/api/unlock", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "refusé", 403)
			return
		}
		c, ok := readCreds(w, r)
		if !ok {
			return
		}
		s, err := vlt.unlock(c.Password)
		if err != nil {
			fail(w, err)
			return
		}
		sendSession(w, s)
	})
	mux.HandleFunc("/api/importvault", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) || r.Method != http.MethodPost {
			http.Error(w, "refusé", 403)
			return
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 200<<20))
		if err == nil {
			err = vlt.importFile(b)
		}
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("/api/backup", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) {
			http.Error(w, "refusé", 401)
			return
		}
		if r.Method == http.MethodPost {
			var c struct {
				Dir  string
				Now  bool
				Pick bool
			}
			b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
			if json.Unmarshal(b, &c) != nil {
				http.Error(w, "requête invalide", 400)
				return
			}
			if c.Pick {
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(map[string]string{"path": pickFolder()})
				return
			}
			var err error
			if c.Now {
				err = vlt.pushExtra()
			} else {
				err = vlt.setExtra(c.Dir)
			}
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(vlt.status())
	})
	mux.HandleFunc("/api/autostart", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) {
			http.Error(w, "refusé", 401)
			return
		}
		if r.Method == http.MethodPost {
			var c struct{ Enabled bool }
			b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<10))
			if json.Unmarshal(b, &c) != nil {
				http.Error(w, "requête invalide", 400)
				return
			}
			if err := setAutostart(c.Enabled); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"available": autostartAvailable, "enabled": autostartEnabled()})
	})
	registerShots(mux, inSession)
	registerImages(mux, vlt, inSession)
	registerDebug(mux, inSession)
	registerFeeds(mux, inSession)
	registerFavs(mux, inSession)
	registerFavicon(mux, inSession)
	registerVeille(mux, inSession)
	registerGcal(mux, inSession)
	registerConn(mux, inSession)
	registerErrLog(mux, inSession)
	mux.HandleFunc("/api/open", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) {
			http.Error(w, "refusé", 401)
			return
		}
		var c struct{ URL string }
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<10))
		if json.Unmarshal(b, &c) != nil || !strings.HasPrefix(c.URL, "https://github.com/ArtemissFR/") {
			http.Error(w, "adresse refusée", 400)
			return
		}
		openExternal(c.URL)
		w.WriteHeader(204)
	})
	mux.HandleFunc("/api/lock", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) {
			http.Error(w, "refusé", 401)
			return
		}
		vlt.pushIfDirty(0)
		vlt.lockNow()
		w.WriteHeader(204)
	})
	mux.HandleFunc("/api/password", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) {
			http.Error(w, "refusé", 401)
			return
		}
		c, ok := readCreds(w, r)
		if !ok {
			return
		}
		if err := vlt.change(c.Current, c.Next); err != nil {
			fail(w, err)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("/api/data", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) {
			http.Error(w, "refusé", 401)
			return
		}
		switch r.Method {
		case http.MethodGet:
			b, err := vlt.read()
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Write(b)
		case http.MethodPost:
			b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 100<<20))
			if err != nil || !json.Valid(b) {
				http.Error(w, "données invalides", 400)
				return
			}
			if err := vlt.write(b); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			w.WriteHeader(204)
		default:
			http.Error(w, "méthode refusée", 405)
		}
	})
	// Refuse tout nom d'hôte autre que l'adresse locale (protection DNS rebinding).
	guard := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := strings.ToLower(r.Host); h != addr && h != "localhost:"+port {
			http.Error(w, "refusé", 403)
			return
		}
		mux.ServeHTTP(w, r)
	})

	go func() {
		if err := http.Serve(ln, guard); err != nil {
			fatal(err.Error())
		}
	}()
	refreshAutostart()
	go func() {
		for range time.Tick(time.Minute) {
			vlt.pushIfDirty(5 * time.Minute)
		}
	}()
	// Fenêtre native ; si WebView2 manque, repli sur une fenêtre Edge ou Chrome.
	nativeFailed = func() {
		go openWindow(dir)
		watchIdle()
	}
	if runNative(dir) {
		time.Sleep(400 * time.Millisecond) // dernier enregistrement éventuel
		vlt.pushIfDirty(0)
		return
	}
	go openWindow(dir)
	watchIdle()
}
