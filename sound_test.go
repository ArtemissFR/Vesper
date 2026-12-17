package main

import (
	"encoding/binary"
	"testing"
)

func TestSoundWav(t *testing.T) {
	for name := range soundSets {
		w := soundWav(name, 80)
		if len(w) < 1000 || string(w[:4]) != "RIFF" || string(w[8:16]) != "WAVEfmt " || string(w[36:40]) != "data" {
			t.Fatal(name)
		}
		if int(binary.LittleEndian.Uint32(w[40:44]))+44 != len(w) {
			t.Fatal(name, "taille")
		}
	}
	if soundWav("inconnu", 50) != nil {
		t.Fatal("son inconnu")
	}
}
