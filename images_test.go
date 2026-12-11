package main

import "testing"

func TestImages(t *testing.T) {
	v := &vault{dir: t.TempDir()}
	if _, err := v.create("Mot-de-passe-1"); err != nil {
		t.Fatal(err)
	}
	png := []byte("\x89PNG\r\n\x1a\ndonnees")
	id, err := v.putImage("image/png", png)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.putImage("text/html", png); err == nil {
		t.Fatal("type accepté")
	}
	if ty, b, err := v.getImage(id); err != nil || ty != "image/png" || string(b) != string(png) {
		t.Fatal(ty, err)
	}
	if _, _, err := v.getImage("../vesper"); err == nil {
		t.Fatal("chemin accepté")
	}
	if err := v.change("Mot-de-passe-1", "Mot-de-passe-2"); err != nil {
		t.Fatal(err)
	}
	if _, b, err := v.getImage(id); err != nil || string(b) != string(png) {
		t.Fatal("après changement de mot de passe", err)
	}
	v.lockNow()
	if _, _, err := v.getImage(id); err == nil {
		t.Fatal("lecture coffre verrouillé")
	}
}
