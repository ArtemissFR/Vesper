package main

import (
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/pkg/edge"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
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
	defer notifyStop()
	nativeMu.Lock()
	nativeWV = w
	nativeMu.Unlock()
	defer func() { nativeMu.Lock(); nativeWV = nil; nativeMu.Unlock() }()
	w.SetSize(900, 620, webview2.HintMin)
	w.Navigate(appURL)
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

// feedProxy suit le proxy défini dans Windows. Les scripts PAC ne sont pas gérés.
func feedProxy(r *http.Request) (*url.URL, error) {
	if u, err := http.ProxyFromEnvironment(r); u != nil || err != nil {
		return u, err
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return nil, nil
	}
	defer k.Close()
	on, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil || on == 0 {
		return nil, nil
	}
	srv, _, err := k.GetStringValue("ProxyServer")
	if err != nil || srv == "" {
		return nil, nil
	}
	for _, p := range strings.Split(srv, ";") { // forme « http=hote:port;https=hote:port »
		if i := strings.IndexByte(p, '='); i >= 0 {
			if p[:i] == r.URL.Scheme {
				srv = p[i+1:]
				break
			}
		}
	}
	if !strings.Contains(srv, "://") {
		srv = "http://" + srv
	}
	return url.Parse(srv)
}

/* Plein écran de la fenêtre native : retrait du cadre et occupation de tout l'écran. */
var (
	nativeMu   sync.Mutex
	nativeWV   webview2.WebView
	fullSaved  [11]uint32
	fullActive bool
)

const wsOverlapped = 0x00CF0000

type monInfo struct {
	Size          uint32
	Monitor, Work [4]int32
	Flags         uint32
}

func applyFullscreen(h uintptr, on bool) {
	gwlStyle := ^uintptr(15) // -16
	style, _, _ := user32.NewProc("GetWindowLongPtrW").Call(h, gwlStyle)
	if on && !fullActive {
		fullSaved[0] = 44
		user32.NewProc("GetWindowPlacement").Call(h, uintptr(unsafe.Pointer(&fullSaved[0])))
		mon, _, _ := user32.NewProc("MonitorFromWindow").Call(h, 2)
		mi := monInfo{Size: uint32(unsafe.Sizeof(monInfo{}))}
		if r, _, _ := user32.NewProc("GetMonitorInfoW").Call(mon, uintptr(unsafe.Pointer(&mi))); r == 0 {
			return
		}
		user32.NewProc("SetWindowLongPtrW").Call(h, gwlStyle, style&^wsOverlapped)
		m := mi.Monitor
		user32.NewProc("SetWindowPos").Call(h, 0, uintptr(m[0]), uintptr(m[1]), uintptr(m[2]-m[0]), uintptr(m[3]-m[1]), 0x0200|0x0020)
		fullActive = true
	} else if !on && fullActive {
		user32.NewProc("SetWindowLongPtrW").Call(h, gwlStyle, style|wsOverlapped)
		user32.NewProc("SetWindowPlacement").Call(h, uintptr(unsafe.Pointer(&fullSaved[0])))
		user32.NewProc("SetWindowPos").Call(h, 0, 0, 0, 0, 0, 0x0001|0x0002|0x0004|0x0200|0x0020)
		fullActive = false
	}
}

// windowFullscreen applique op (on, off, toggle ou get) et renvoie l'état obtenu.
func windowFullscreen(op string) (native, full bool) {
	nativeMu.Lock()
	w := nativeWV
	nativeMu.Unlock()
	if w == nil {
		return false, false
	}
	done := make(chan bool, 1)
	w.Dispatch(func() {
		h := uintptr(w.Window())
		switch op {
		case "on":
			applyFullscreen(h, true)
		case "off":
			applyFullscreen(h, false)
		case "toggle":
			applyFullscreen(h, !fullActive)
		}
		done <- fullActive
	})
	select {
	case f := <-done:
		return true, f
	case <-time.After(3 * time.Second):
		return true, fullActive
	}
}
