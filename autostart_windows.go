package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

const (
	autostartAvailable = true
	runKey             = `Software\Microsoft\Windows\CurrentVersion\Run`
)

func exeCommand() string {
	p, _ := os.Executable()
	return `"` + p + `"`
}

func autostartEnabled() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	_, _, err = k.GetStringValue("Vesper")
	return err == nil
}

func setAutostart(on bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if on {
		return k.SetStringValue("Vesper", exeCommand())
	}
	if err := k.DeleteValue("Vesper"); err != nil && err != registry.ErrNotExist {
		return err
	}
	return nil
}

// refreshAutostart corrige le chemin si l'exécutable a été déplacé.
func refreshAutostart() {
	if autostartEnabled() {
		setAutostart(true)
	}
}

type browseInfo struct {
	owner, root uintptr
	display     *uint16
	title       *uint16
	flags       uint32
	fn, param   uintptr
	image       int32
}

// pickFolder ouvre le sélecteur de dossier de Windows.
func pickFolder() string {
	out := make(chan string, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		ole := syscall.NewLazyDLL("ole32.dll")
		shell := syscall.NewLazyDLL("shell32.dll")
		ole.NewProc("CoInitialize").Call(0)
		defer ole.NewProc("CoUninitialize").Call()
		class, _ := syscall.UTF16PtrFromString("webview")
		name, _ := syscall.UTF16PtrFromString("Vesper")
		owner, _, _ := user32.NewProc("FindWindowW").Call(uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(name)))
		title, _ := syscall.UTF16PtrFromString("Choisissez le dossier de sauvegarde")
		buf := make([]uint16, 1024)
		bi := browseInfo{owner: owner, display: &buf[0], title: title, flags: 0x41}
		pidl, _, _ := shell.NewProc("SHBrowseForFolderW").Call(uintptr(unsafe.Pointer(&bi)))
		if pidl == 0 {
			out <- ""
			return
		}
		defer ole.NewProc("CoTaskMemFree").Call(pidl)
		shell.NewProc("SHGetPathFromIDListW").Call(pidl, uintptr(unsafe.Pointer(&buf[0])))
		out <- syscall.UTF16ToString(buf)
	}()
	return <-out
}

// launchFile demande à Windows d'ouvrir le fichier avec son application habituelle.
func launchFile(p string) error {
	verb, _ := syscall.UTF16PtrFromString("open")
	file, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return err
	}
	dir, _ := syscall.UTF16PtrFromString(filepath.Dir(p))
	r, _, _ := syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)), 0, uintptr(unsafe.Pointer(dir)), 1)
	if r <= 32 {
		return errors.New("Windows n'a pas pu ouvrir ce fichier")
	}
	return nil
}

type openFileName struct {
	structSize      uint32
	owner, instance uintptr
	filter          *uint16
	customFilter    *uint16
	maxCustom       uint32
	filterIndex     uint32
	file            *uint16
	maxFile         uint32
	fileTitle       *uint16
	maxFileTitle    uint32
	initialDir      *uint16
	title           *uint16
	flags           uint32
	fileOffset      uint16
	fileExtension   uint16
	defExt          *uint16
	custData, hook  uintptr
	templateName    *uint16
	reserved        uintptr
	reserved2       uint32
	flagsEx         uint32
}

// pickFile ouvre le sélecteur de fichier de Windows, sans suivre les raccourcis.
func pickFile() string {
	out := make(chan string, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		class, _ := syscall.UTF16PtrFromString("webview")
		name, _ := syscall.UTF16PtrFromString("Vesper")
		owner, _, _ := user32.NewProc("FindWindowW").Call(uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(name)))
		filter := utf16.Encode([]rune("Applications et raccourcis\x00*.exe;*.lnk;*.bat;*.cmd;*.ps1;*.url\x00Tous les fichiers\x00*.*\x00\x00"))
		title, _ := syscall.UTF16PtrFromString("Choisissez une application ou un fichier")
		buf := make([]uint16, 4096)
		o := openFileName{owner: owner, filter: &filter[0], filterIndex: 1, file: &buf[0], maxFile: uint32(len(buf)), title: title, flags: 0x1000 | 0x800 | 0x8 | 0x100000}
		o.structSize = uint32(unsafe.Sizeof(o))
		r, _, _ := syscall.NewLazyDLL("comdlg32.dll").NewProc("GetOpenFileNameW").Call(uintptr(unsafe.Pointer(&o)))
		if r == 0 {
			out <- ""
			return
		}
		out <- syscall.UTF16ToString(buf)
	}()
	return <-out
}
