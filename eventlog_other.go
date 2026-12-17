//go:build !windows

package main

import "errors"

func runWevtutil(args ...string) (string, error) {
	return "", errors.New("l'observateur d'événements n'est disponible que sous Windows")
}
