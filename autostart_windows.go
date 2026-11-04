package main

import (
	"os"
	"runtime"
	"syscall"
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
