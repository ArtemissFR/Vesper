package main

import (
	"os"
	"syscall"
	"unsafe"
)

func fatal(msg string) {
	t, _ := syscall.UTF16PtrFromString("SatelBoard")
	m, _ := syscall.UTF16PtrFromString(msg)
	syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x10)
	os.Exit(1)
}
