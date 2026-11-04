package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const secret = "INC-TRES-SECRET"

func setup(t *testing.T) *vault {
	d := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", d+"/cfg")
	t.Setenv("HOME", d)
	os.MkdirAll(d+"/backups", 0o700)
	os.WriteFile(filepath.Join(d, plainName), []byte(`{"entries":[{"nom":"`+secret+`"}],"todos":[],"notes":[]}`), 0o600)
	os.WriteFile(filepath.Join(d, "backups", "satelboard-2026-11-01.json"), []byte(secret), 0o600)
	return &vault{dir: d}
}

func TestLifecycle(t *testing.T) {
	v := setup(t)
	if _, err := v.create("court"); !errors.Is(err, errWeak) {
		t.Fatal("mot de passe faible accepté")
	}
	if _, err := v.create("bon-mot-de-passe"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(v.dir, plainName)); err == nil {
		t.Fatal("fichier clair conservé")
	}
	if _, err := os.Stat(filepath.Join(v.dir, "backups", "satelboard-2026-11-01.json")); err == nil {
		t.Fatal("copie claire conservée")
	}
	raw, _ := os.ReadFile(v.path())
	if bytes.Contains(raw, []byte(secret)) {
		t.Fatal("texte clair dans le coffre")
	}
	got, err := v.read()
	if err != nil || !bytes.Contains(got, []byte(secret)) {
		t.Fatal("relecture", err)
	}
	if !json.Valid(got) {
		t.Fatal("json")
	}
	s1 := v.session
	v.lockNow()
	if _, err := v.read(); !errors.Is(err, errLocked) {
		t.Fatal("lecture après verrouillage")
	}
	if v.validSession(s1) {
		t.Fatal("session valide après verrouillage")
	}
	if _, err := v.unlock("mauvais-mot-de-passe"); !errors.Is(err, errBadPassword) {
		t.Fatal("mauvais mot de passe accepté", err)
	}
	if _, err := v.unlock("bon-mot-de-passe"); err != nil {
		t.Fatal(err)
	}
	if err := v.write([]byte(`{"x":"nouveau"}`)); err != nil {
		t.Fatal(err)
	}
	if err := v.change("erreur-de-saisie", "nouveau-secret"); !errors.Is(err, errBadPassword) {
		t.Fatal("changement sans bon mot de passe", err)
	}
	if err := v.change("bon-mot-de-passe", "nouveau-secret"); err != nil {
		t.Fatal(err)
	}
	if err := v.write([]byte(`{"x":"apres"}`)); err != nil {
		t.Fatal(err)
	}
	v.lockNow()
	if _, err := v.unlock("bon-mot-de-passe"); err == nil {
		t.Fatal("ancien mot de passe accepté")
	}
	if _, err := v.unlock("nouveau-secret"); err != nil {
		t.Fatal(err)
	}
	if b, _ := v.read(); string(b) != `{"x":"apres"}` {
		t.Fatal(string(b))
	}
	if m, _ := filepath.Glob(v.dir + "/backups/*.vault"); len(m) != 1 {
		t.Fatal("sauvegarde chiffrée absente", m)
	}
}

func TestTamper(t *testing.T) {
	v := setup(t)
	v.create("bon-mot-de-passe")
	v.lockNow()
	orig, _ := os.ReadFile(v.path())
	for _, i := range []int{len(orig) - 1, len(orig) - 40} {
		b := append([]byte{}, orig...)
		b[i] ^= 1
		os.WriteFile(v.path(), b, 0o600)
		if _, err := v.unlock("bon-mot-de-passe"); err == nil {
			t.Fatal("contenu modifié accepté")
		}
	}
	// En-tête modifié : un paramètre KDF change donc la clé est refusée.
	b := bytes.Replace(orig, []byte(`"time":3`), []byte(`"time":4`), 1)
	os.WriteFile(v.path(), b, 0o600)
	if _, err := v.unlock("bon-mot-de-passe"); err == nil {
		t.Fatal("en-tête modifié accepté")
	}
	os.WriteFile(v.path(), []byte("nimporte quoi"), 0o600)
	if _, err := v.unlock("bon-mot-de-passe"); !errors.Is(err, errCorrupt) {
		t.Fatal(err)
	}
}

func TestMigrateVault(t *testing.T) {
	v := setup(t)
	if _, err := v.create("bon-mot-de-passe"); err != nil {
		t.Fatal(err)
	}
	v.lockNow()
	old := filepath.Join(v.dir, "workboard.vault")
	os.Rename(v.path(), old)
	migrateVault(v.dir)
	if _, err := v.unlock("bon-mot-de-passe"); err != nil {
		t.Fatal(err)
	}
	if b, _ := v.read(); !bytes.Contains(b, []byte(secret)) {
		t.Fatal("données perdues")
	}
	if _, err := os.Stat(old); err != nil {
		t.Fatal("ancien coffre retiré")
	}
}

func TestMigrateFromProfile(t *testing.T) {
	v := setup(t)
	if _, err := v.create("bon-mot-de-passe"); err != nil {
		t.Fatal(err)
	}
	v.lockNow()
	cfg, _ := os.UserConfigDir()
	os.MkdirAll(filepath.Join(cfg, "WorkBoard"), 0o700)
	os.Rename(v.path(), filepath.Join(cfg, "WorkBoard", "workboard.vault"))
	migrateVault(v.dir)
	if _, err := v.unlock("bon-mot-de-passe"); err != nil {
		t.Fatal(err)
	}
}

func TestExtraBackup(t *testing.T) {
	v := setup(t)
	v.create("bon-mot-de-passe")
	if err := v.setExtra(v.dir); err == nil {
		t.Fatal("dossier du coffre accepté")
	}
	if err := v.setExtra(v.dir + "/absent"); err == nil {
		t.Fatal("dossier absent accepté")
	}
	ex := t.TempDir()
	if err := v.setExtra(ex); err != nil {
		t.Fatal(err)
	}
	v.write([]byte(`{"x":1}`))
	if !v.dirty {
		t.Fatal("changement non signalé")
	}
	v.pushIfDirty(0)
	got, _ := os.ReadFile(filepath.Join(ex, vaultName))
	cur, _ := os.ReadFile(v.path())
	if !bytes.Equal(got, cur) || v.dirty {
		t.Fatal("copie différente")
	}
	if m, _ := filepath.Glob(ex + "/vesper-*.vault"); len(m) != 1 {
		t.Fatal(m)
	}
	os.RemoveAll(ex)
	if v.pushExtra() == nil || v.status().Err == "" {
		t.Fatal("erreur non signalée")
	}
}
