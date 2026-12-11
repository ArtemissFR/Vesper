package main

// Coffre chiffré : clé dérivée du mot de passe maître par Argon2id,
// données chiffrées et authentifiées par AES-256-GCM.
// Format : "SBV1\n" + en-tête JSON + "\n" + nonce + données chiffrées.
// L'ensemble de l'en-tête est authentifié (données associées GCM).

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	vaultName  = "vesper.vault"
	plainName  = "satelboard.json"
	legacyName = "journal-de-bord.json"
	magic      = "SBV1\n"
	minPw      = 8
)

var (
	errBadPassword = errors.New("mot de passe incorrect")
	errCorrupt     = errors.New("fichier du coffre illisible ou endommagé")
	errLocked      = errors.New("coffre verrouillé")
	errWeak        = fmt.Errorf("le mot de passe doit contenir au moins %d caractères", minPw)
)

type kdfParams struct {
	Format  string `json:"format"`
	V       int    `json:"v"`
	KDF     string `json:"kdf"`
	Time    uint32 `json:"time"`
	MemKiB  uint32 `json:"memKiB"`
	Threads uint8  `json:"threads"`
	Salt    []byte `json:"salt"`
}

type vault struct {
	sync.Mutex
	dir     string
	key     []byte
	aad     []byte
	session string

	extra    string // dossier de sauvegarde supplémentaire
	dirty    bool
	lastPush time.Time
	pushErr  string
}

func (v *vault) path() string { return filepath.Join(v.dir, vaultName) }

func (v *vault) exists() bool {
	_, err := os.Stat(v.path())
	return err == nil
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func newHeader() ([]byte, kdfParams) {
	p := kdfParams{Format: "vesper-vault", V: 1, KDF: "argon2id", Time: 3, MemKiB: 128 * 1024, Threads: 4, Salt: randomBytes(16)}
	h, _ := json.Marshal(p)
	return append(append([]byte(magic), h...), '\n'), p
}

func derive(pw string, p kdfParams) []byte {
	return argon2.IDKey([]byte(pw), p.Salt, p.Time, p.MemKiB, p.Threads, 32)
}

func gcm(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return a
}

func seal(key, aad, plain []byte) []byte {
	a := gcm(key)
	n := randomBytes(a.NonceSize())
	out := append(append([]byte{}, aad...), n...)
	return a.Seal(out, n, plain, aad)
}

// split sépare l'en-tête authentifié du contenu et valide les paramètres.
func split(b []byte) (aad, body []byte, p kdfParams, err error) {
	if !bytes.HasPrefix(b, []byte(magic)) {
		return nil, nil, p, errCorrupt
	}
	i := bytes.IndexByte(b[len(magic):], '\n')
	if i < 0 {
		return nil, nil, p, errCorrupt
	}
	end := len(magic) + i + 1
	if json.Unmarshal(b[len(magic):end-1], &p) != nil || p.KDF != "argon2id" || p.V != 1 ||
		len(p.Salt) < 16 || p.Time == 0 || p.Time > 64 || p.Threads == 0 || p.MemKiB < 8*1024 || p.MemKiB > 4<<20 {
		return nil, nil, kdfParams{}, errCorrupt
	}
	if len(b)-end < 12+16 {
		return nil, nil, p, errCorrupt
	}
	return b[:end], b[end:], p, nil
}

func open(key, aad, body []byte) ([]byte, error) {
	a := gcm(key)
	n := a.NonceSize()
	return a.Open(nil, body[:n], body[n:], aad)
}

func (v *vault) newSession() string {
	v.session = hex.EncodeToString(randomBytes(32))
	return v.session
}

func (v *vault) validSession(s string) bool {
	v.Lock()
	defer v.Unlock()
	return v.key != nil && v.session != "" && subtle.ConstantTimeCompare([]byte(s), []byte(v.session)) == 1
}

// create crée le coffre, vérifie sa relecture, puis seulement supprime les
// fichiers non chiffrés.
func (v *vault) create(pw string) (string, error) {
	v.Lock()
	defer v.Unlock()
	if len(pw) < minPw {
		return "", errWeak
	}
	if v.exists() {
		return "", errors.New("un coffre existe déjà")
	}
	plain := legacyPlain(v.dir)
	aad, p := newHeader()
	key := derive(pw, p)
	data := seal(key, aad, plain)
	if err := writeAtomic(v.path(), data); err != nil {
		return "", err
	}
	back, err := os.ReadFile(v.path())
	if err != nil {
		return "", err
	}
	a2, body, _, err := split(back)
	if err != nil {
		return "", err
	}
	if got, err := open(key, a2, body); err != nil || !bytes.Equal(got, plain) {
		os.Remove(v.path())
		return "", errors.New("la vérification du coffre a échoué, aucune donnée n'a été modifiée")
	}
	purgePlain(v.dir)
	v.key, v.aad = key, aad
	return v.newSession(), nil
}

func (v *vault) unlock(pw string) (string, error) {
	v.Lock()
	defer v.Unlock()
	b, err := os.ReadFile(v.path())
	if err != nil {
		return "", err
	}
	aad, body, p, err := split(b)
	if err != nil {
		return "", err
	}
	key := derive(pw, p)
	if _, err := open(key, aad, body); err != nil {
		wipe(key)
		return "", errBadPassword
	}
	wipe(v.key)
	v.key, v.aad = key, append([]byte{}, aad...)
	return v.newSession(), nil
}

func (v *vault) lockNow() {
	v.Lock()
	defer v.Unlock()
	wipe(v.key)
	v.key, v.aad, v.session = nil, nil, ""
}

func (v *vault) read() ([]byte, error) {
	v.Lock()
	defer v.Unlock()
	if v.key == nil {
		return nil, errLocked
	}
	b, err := os.ReadFile(v.path())
	if err != nil {
		return nil, err
	}
	aad, body, _, err := split(b)
	if err != nil {
		return nil, err
	}
	out, err := open(v.key, aad, body)
	if err != nil {
		return nil, errCorrupt
	}
	return out, nil
}

func (v *vault) write(plain []byte) error {
	v.Lock()
	defer v.Unlock()
	if v.key == nil {
		return errLocked
	}
	v.backup()
	v.dirty = true
	return writeAtomic(v.path(), seal(v.key, v.aad, plain))
}

func (v *vault) change(cur, next string) error {
	v.Lock()
	defer v.Unlock()
	if v.key == nil {
		return errLocked
	}
	if len(next) < minPw {
		return errWeak
	}
	b, err := os.ReadFile(v.path())
	if err != nil {
		return err
	}
	aad, body, p, err := split(b)
	if err != nil {
		return err
	}
	old := derive(cur, p)
	defer wipe(old)
	plain, err := open(old, aad, body)
	if err != nil {
		return errBadPassword
	}
	naad, np := newHeader()
	key := derive(next, np)
	if err := writeAtomic(v.path(), seal(key, naad, plain)); err != nil {
		return err
	}
	v.reencImages(old, key)
	wipe(v.key)
	v.key, v.aad = key, naad
	return nil
}

type extraStatus struct {
	Dir  string `json:"dir"`
	Last string `json:"last"`
	Err  string `json:"err"`
}

func (v *vault) status() extraStatus {
	v.Lock()
	defer v.Unlock()
	st := extraStatus{Dir: v.extra, Err: v.pushErr}
	if !v.lastPush.IsZero() {
		st.Last = v.lastPush.Format(time.RFC3339)
	}
	return st
}

// setExtra choisit le dossier supplémentaire, puis y dépose une première copie.
func (v *vault) setExtra(dir string) error {
	if dir != "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return err
		}
		if same, _ := filepath.Abs(v.dir); abs == same {
			return errors.New("choisissez un dossier différent de celui du coffre")
		}
		if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
			return errors.New("ce dossier est introuvable")
		}
	}
	v.Lock()
	v.extra, v.pushErr, v.lastPush = dir, "", time.Time{}
	v.Unlock()
	if dir == "" {
		return nil
	}
	return v.pushExtra()
}

// pushExtra copie le coffre chiffré : dernière version et copie du jour.
func (v *vault) pushExtra() error {
	v.Lock()
	dir := v.extra
	b, err := os.ReadFile(v.path())
	v.Unlock()
	if dir == "" {
		return nil
	}
	if err == nil {
		if err = writeAtomic(filepath.Join(dir, vaultName), b); err == nil {
			err = writeAtomic(filepath.Join(dir, "vesper-"+time.Now().Format("2006-01-02")+".vault"), b)
		}
		if err == nil {
			err = copyImages(v.imgDir(), filepath.Join(dir, "images"))
		}
	}
	v.Lock()
	defer v.Unlock()
	if err != nil {
		v.pushErr = err.Error()
		return err
	}
	v.pushErr, v.dirty, v.lastPush = "", false, time.Now()
	old, _ := filepath.Glob(filepath.Join(dir, "vesper-*.vault"))
	sort.Strings(old)
	for len(old) > 30 {
		os.Remove(old[0])
		old = old[1:]
	}
	return nil
}

// pushIfDirty envoie les changements en attente, au plus tous les délais donnés.
func (v *vault) pushIfDirty(min time.Duration) {
	v.Lock()
	ok := v.extra != "" && v.dirty && time.Since(v.lastPush) >= min
	v.Unlock()
	if ok {
		v.pushExtra()
	}
}

func writeAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(b); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// backup garde une copie chiffrée par jour, pendant 30 jours.
func (v *vault) backup() {
	dir := filepath.Join(v.dir, "backups")
	dst := filepath.Join(dir, "vesper-"+time.Now().Format("2006-01-02")+".vault")
	if _, err := os.Stat(dst); err == nil {
		return
	}
	cur, err := os.ReadFile(v.path())
	if err != nil || os.MkdirAll(dir, 0o700) != nil || os.WriteFile(dst, cur, 0o600) != nil {
		return
	}
	old, _ := filepath.Glob(filepath.Join(dir, "vesper-*.vault"))
	sort.Strings(old)
	for len(old) > 30 {
		os.Remove(old[0])
		old = old[1:]
	}
}

// migrateVault reprend le coffre des anciennes versions WorkBoard et SatelBoard.
// L'ancien fichier, toujours chiffré, reste en place par sécurité.
func migrateVault(dir string) {
	dst := filepath.Join(dir, vaultName)
	if _, err := os.Stat(dst); err == nil {
		return
	}
	src := []string{filepath.Join(dir, "workboard.vault"), filepath.Join(dir, "satelboard.vault")}
	if c, err := os.UserConfigDir(); err == nil {
		src = append(src, filepath.Join(c, "WorkBoard", "workboard.vault"), filepath.Join(c, "SatelBoard", "satelboard.vault"))
	}
	for _, p := range src {
		if b, err := os.ReadFile(p); err == nil {
			if _, _, _, err := split(b); err == nil && writeAtomic(dst, b) == nil {
				return
			}
		}
	}
}

// importFile dépose un coffre existant quand aucun coffre n'est présent.
func (v *vault) importFile(b []byte) error {
	v.Lock()
	defer v.Unlock()
	if v.exists() {
		return errors.New("un coffre existe déjà")
	}
	if _, _, _, err := split(b); err != nil {
		return err
	}
	return writeAtomic(v.path(), b)
}

func legacyPaths(dir string) []string {
	out := []string{filepath.Join(dir, plainName), filepath.Join(dir, legacyName)}
	if c, err := os.UserConfigDir(); err == nil {
		out = append(out, filepath.Join(c, "JournalDeBord", legacyName))
	}
	return out
}

func legacyPlain(dir string) []byte {
	for _, p := range legacyPaths(dir) {
		if b, err := os.ReadFile(p); err == nil && json.Valid(b) {
			return b
		}
	}
	return []byte{}
}

func hasLegacy(dir string) bool { return len(legacyPlain(dir)) > 0 }

func purgePlain(dir string) {
	for _, p := range legacyPaths(dir) {
		os.Remove(p)
	}
	for _, pat := range []string{"satelboard-*.json", "journal-*.json"} {
		old, _ := filepath.Glob(filepath.Join(dir, "backups", pat))
		for _, p := range old {
			os.Remove(p)
		}
	}
}
