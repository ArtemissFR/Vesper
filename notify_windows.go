package main

// Notifications Windows : une icône dans la zone de notification sert à afficher
// des bulles, qui apparaissent comme des notifications du système. Un clic sur
// la notification ramène Vesper au premier plan et ouvre l'élément concerné.

import (
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

type notifyIconData struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         [16]byte
	HBalloonIcon     uintptr
}

type wndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type winMsg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      [2]int32
	_       uint32
}

const (
	nimAdd, nimModify, nimDelete, nimSetVersion = 0, 1, 2, 4
	nifMessage, nifIcon, nifTip, nifInfo        = 1, 2, 4, 0x10
	wmTray                                      = 0x8000 + 1
	wmNotify                                    = 0x8000 + 2
	ninBalloonUserClick                         = 0x405
	wmLButtonUp                                 = 0x202
)

var (
	shell32  = syscall.NewLazyDLL("shell32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	ntfMu    sync.Mutex
	ntfOnce  sync.Once
	ntfHwnd  uintptr
	ntfNext  struct {
		title, text, tag string
		mute             bool
	}
	winmm    = syscall.NewLazyDLL("winmm.dll")
	sndMu    sync.Mutex
	sndBuf   []byte // gardé en mémoire pendant la lecture asynchrone
	ntfShown string // tag de la dernière notification affichée
	ntfClick string // tag cliqué, en attente de lecture par l'interface
	ntfOK    bool
)

func ntfData() notifyIconData {
	d := notifyIconData{HWnd: ntfHwnd, UID: 1}
	d.CbSize = uint32(unsafe.Sizeof(d))
	return d
}

func ntfFocus() {
	nativeMu.Lock()
	w := nativeWV
	nativeMu.Unlock()
	if w == nil {
		return
	}
	h := uintptr(w.Window())
	if min, _, _ := user32.NewProc("IsIconic").Call(h); min != 0 {
		user32.NewProc("ShowWindow").Call(h, 9)
	}
	user32.NewProc("SetForegroundWindow").Call(h)
}

func ntfProc(h uintptr, msg uint32, wp, lp uintptr) uintptr {
	switch msg {
	case wmTray:
		switch uint32(lp & 0xFFFF) {
		case ninBalloonUserClick:
			ntfMu.Lock()
			ntfClick = ntfShown
			ntfMu.Unlock()
			ntfFocus()
		case wmLButtonUp:
			ntfFocus()
		}
		return 0
	case wmNotify:
		ntfMu.Lock()
		n := ntfNext
		ntfShown = n.tag
		ntfMu.Unlock()
		d := ntfData()
		d.UFlags = nifInfo
		copy(d.SzInfoTitle[:63], syscall.StringToUTF16(clipRunes(n.title, 60)))
		copy(d.SzInfo[:255], syscall.StringToUTF16(clipRunes(n.text, 250)))
		d.DwInfoFlags = 0x4 | 0x20 // icône de l'application, grande taille
		if n.mute {
			d.DwInfoFlags |= 0x10 // sans le son Windows : Vesper joue le sien ou aucun
		}
		mod, _, _ := kernel32.NewProc("GetModuleHandleW").Call(0)
		d.HBalloonIcon, _, _ = user32.NewProc("LoadIconW").Call(mod, iconResource)
		shell32.NewProc("Shell_NotifyIconW").Call(nimModify, uintptr(unsafe.Pointer(&d)))
		return 0
	}
	r, _, _ := user32.NewProc("DefWindowProcW").Call(h, uintptr(msg), wp, lp)
	return r
}

func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func ntfStart() {
	ready := make(chan bool)
	go func() {
		runtime.LockOSThread()
		mod, _, _ := kernel32.NewProc("GetModuleHandleW").Call(0)
		cls, _ := syscall.UTF16PtrFromString("VesperNotify")
		wc := wndClassEx{LpfnWndProc: syscall.NewCallback(ntfProc), HInstance: mod, LpszClassName: cls}
		wc.CbSize = uint32(unsafe.Sizeof(wc))
		user32.NewProc("RegisterClassExW").Call(uintptr(unsafe.Pointer(&wc)))
		h, _, _ := user32.NewProc("CreateWindowExW").Call(0, uintptr(unsafe.Pointer(cls)), 0, 0, 0, 0, 0, 0, ^uintptr(2), 0, mod, 0)
		if h == 0 {
			ready <- false
			return
		}
		ntfHwnd = h
		d := ntfData()
		d.UFlags = nifMessage | nifIcon | nifTip
		d.UCallbackMessage = wmTray
		d.HIcon, _, _ = user32.NewProc("LoadIconW").Call(mod, iconResource)
		copy(d.SzTip[:127], syscall.StringToUTF16("Vesper"))
		r, _, _ := shell32.NewProc("Shell_NotifyIconW").Call(nimAdd, uintptr(unsafe.Pointer(&d)))
		if r == 0 {
			ready <- false
			return
		}
		d.UVersion = 4
		shell32.NewProc("Shell_NotifyIconW").Call(nimSetVersion, uintptr(unsafe.Pointer(&d)))
		ready <- true
		var m winMsg
		for {
			r, _, _ := user32.NewProc("GetMessageW").Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 {
				return
			}
			user32.NewProc("TranslateMessage").Call(uintptr(unsafe.Pointer(&m)))
			user32.NewProc("DispatchMessageW").Call(uintptr(unsafe.Pointer(&m)))
		}
	}()
	ntfOK = <-ready
}

// playSound joue un son de Vesper (sans attendre la fin).
func playSound(name string, vol int) bool {
	w := soundWav(name, vol)
	if w == nil {
		return false
	}
	sndMu.Lock()
	defer sndMu.Unlock()
	sndBuf = w
	r, _, _ := winmm.NewProc("PlaySoundW").Call(uintptr(unsafe.Pointer(&sndBuf[0])), 0, 0x0004|0x0001|0x0002)
	return r != 0
}

// notifySend affiche une notification Windows ; sound vaut none, system ou un son de Vesper.
func notifySend(title, text, tag, sound string, vol int) bool {
	ntfOnce.Do(ntfStart)
	if !ntfOK {
		return false
	}
	if sound != "system" && sound != "none" {
		playSound(sound, vol)
	}
	ntfMu.Lock()
	ntfNext.title, ntfNext.text, ntfNext.tag, ntfNext.mute = title, text, tag, sound != "system"
	ntfMu.Unlock()
	user32.NewProc("PostMessageW").Call(ntfHwnd, wmNotify, 0, 0)
	return true
}

// notifyClicked renvoie, une seule fois, le tag de la notification cliquée.
func notifyClicked() string {
	ntfMu.Lock()
	defer ntfMu.Unlock()
	t := ntfClick
	ntfClick = ""
	return t
}

// notifyStop retire l'icône de la zone de notification à la fermeture.
func notifyStop() {
	if ntfHwnd == 0 {
		return
	}
	d := ntfData()
	shell32.NewProc("Shell_NotifyIconW").Call(nimDelete, uintptr(unsafe.Pointer(&d)))
}
