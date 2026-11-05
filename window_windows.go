package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/pkg/edge"
	"golang.org/x/sys/windows"
)

const iconResource = 2

func init() { runtime.LockOSThread() }

var user32 = syscall.NewLazyDLL("user32.dll")

// runNative affiche Vesper dans sa propre fenêtre et retourne à sa fermeture.
// Il renvoie false si le composant WebView2 n'est pas disponible.
func runNative(dir string) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	edge.OnFail = nativeFailed
	cache := filepath.Join(dir, ".webview")
	if d, err := os.UserCacheDir(); err == nil {
		cache = filepath.Join(d, "Vesper", "webview")
	}
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		DataPath:      cache,
		AutoFocus:     true,
		WindowOptions: webview2.WindowOptions{Title: "Vesper", Width: 1280, Height: 860, IconId: iconResource, Center: true},
	})
	if w == nil {
		return false
	}
	defer w.Destroy()
	w.SetSize(900, 620, webview2.HintMin)
	w.Navigate(url)
	w.Run()
	return true
}

// focusExisting ramène au premier plan la fenêtre déjà ouverte.
func focusExisting() bool {
	class, _ := syscall.UTF16PtrFromString("webview")
	title, _ := syscall.UTF16PtrFromString("Vesper")
	h, _, _ := user32.NewProc("FindWindowW").Call(uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(title)))
	if h == 0 {
		return false
	}
	if min, _, _ := user32.NewProc("IsIconic").Call(h); min != 0 {
		user32.NewProc("ShowWindow").Call(h, 9)
	}
	user32.NewProc("SetForegroundWindow").Call(h)
	return true
}

func openExternal(u string) { exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start() }

const canOpenFiles = true

// openShot ouvre l'image, ou la sélectionne dans l'Explorateur.
func openShot(p string, folder bool) {
	if folder {
		cmd := exec.Command("explorer.exe")
		cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `explorer.exe /select,"` + p + `"`}
		cmd.Start()
		return
	}
	exec.Command("rundll32", "url.dll,FileProtocolHandler", p).Start()
}

// defaultShotDir suit le dossier réel de Windows, y compris s'il est redirigé vers OneDrive.
func defaultShotDir() string {
	if p, err := windows.KnownFolderPath(windows.FOLDERID_Screenshots, 0); err == nil && p != "" {
		return p
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, "Pictures", "Screenshots")
}
