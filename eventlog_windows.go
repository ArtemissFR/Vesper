package main

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func runWevtutil(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	sys, _ := syscall.Getenv("SystemRoot")
	if sys == "" {
		sys = `C:\Windows`
	}
	cmd := exec.CommandContext(ctx, filepath.Join(sys, "System32", "wevtutil.exe"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.Output()
	uni := len(args) > 0 && args[0] == "qe"
	if err != nil {
		msg := ""
		if ee, ok := err.(*exec.ExitError); ok {
			msg = strings.TrimSpace(string(ee.Stderr))
		}
		if ctx.Err() != nil {
			return "", errors.New("la lecture du journal a pris trop de temps : réduisez la période")
		}
		low := strings.ToLower(msg)
		switch {
		case strings.Contains(low, "access") || strings.Contains(low, "accès") || strings.Contains(low, "5:"):
			return "", errors.New("accès refusé à ce journal : lancez Vesper en administrateur pour le lire (journal Sécurité notamment)")
		case strings.Contains(low, "15007") || strings.Contains(low, "not found") || strings.Contains(low, "introuvable"):
			return "", errors.New("journal introuvable sur ce poste")
		}
		if msg == "" {
			msg = err.Error()
		}
		return "", errors.New("lecture impossible : " + clip(msg, 300))
	}
	if uni {
		return utf16Text(out), nil
	}
	return string(out), nil
}
