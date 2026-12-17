package main

// Lecture des processus sous Windows : temps processeur, mémoire de travail,
// entrées-sorties et compte propriétaire de chaque processus.

import (
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

func init() {
	snapProcs = winProcs
	snapSystem = winSys
}

type ioCounters struct{ ReadOps, WriteOps, OtherOps, Read, Write, Other uint64 }

type memCounters struct {
	Cb                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

type memStatusEx struct {
	Length, MemoryLoad                                                                  uint32
	TotalPhys, AvailPhys, TotalPageFile, AvailPageFile, TotalVirtual, AvailVirtual, Ext uint64
}

var (
	k32        = windows.NewLazySystemDLL("kernel32.dll")
	pGetIO     = k32.NewProc("GetProcessIoCounters")
	pGetMem    = k32.NewProc("K32GetProcessMemoryInfo")
	pSysTimes  = k32.NewProc("GetSystemTimes")
	pMemStatus = k32.NewProc("GlobalMemoryStatusEx")
	ownerMu    sync.Mutex
	ownerCache = map[string][2]string{} // clé processus -> compte, chemin
)

func ftSec(f windows.Filetime) float64 {
	return float64(uint64(f.HighDateTime)<<32|uint64(f.LowDateTime)) / 1e7
}

func procOwner(h windows.Handle) string {
	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) != nil {
		return ""
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return ""
	}
	acc, dom, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		return u.User.Sid.String()
	}
	if dom != "" {
		return dom + `\` + acc
	}
	return acc
}

func winProcs() ([]procSnap, bool, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, false, err
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []procSnap
	part := false
	seen := map[string]bool{}
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		p := procSnap{PID: e.ProcessID, Name: windows.UTF16ToString(e.ExeFile[:])}
		if p.PID == 0 {
			continue
		}
		h, herr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, p.PID)
		if herr != nil {
			h, herr = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, p.PID)
		}
		if herr != nil {
			part = true
			out = append(out, p)
			continue
		}
		var c, x, k, u windows.Filetime
		if windows.GetProcessTimes(h, &c, &x, &k, &u) == nil {
			p.CPU = ftSec(k) + ftSec(u)
			p.Start = int64(uint64(c.HighDateTime)<<32 | uint64(c.LowDateTime))
		}
		var mc memCounters
		mc.Cb = uint32(unsafe.Sizeof(mc))
		if r, _, _ := pGetMem.Call(uintptr(h), uintptr(unsafe.Pointer(&mc)), uintptr(mc.Cb)); r != 0 {
			p.WS = uint64(mc.WorkingSetSize)
		}
		var io ioCounters
		if r, _, _ := pGetIO.Call(uintptr(h), uintptr(unsafe.Pointer(&io))); r != 0 {
			p.IO = io.Read + io.Write
		}
		k2 := pkey(p)
		seen[k2] = true
		ownerMu.Lock()
		o, ok := ownerCache[k2]
		ownerMu.Unlock()
		if !ok {
			o[0] = procOwner(h)
			buf := make([]uint16, 1024)
			n := uint32(len(buf))
			if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
				o[1] = windows.UTF16ToString(buf[:n])
			}
			ownerMu.Lock()
			ownerCache[k2] = o
			ownerMu.Unlock()
		}
		p.User, p.Path = o[0], o[1]
		windows.CloseHandle(h)
		out = append(out, p)
	}
	ownerMu.Lock()
	for k := range ownerCache {
		if !seen[k] {
			delete(ownerCache, k)
		}
	}
	ownerMu.Unlock()
	return out, part, nil
}

func winSys() (sysSnap, error) {
	var s sysSnap
	var idle, kern, user windows.Filetime
	if r, _, err := pSysTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kern)), uintptr(unsafe.Pointer(&user))); r == 0 {
		return s, err
	}
	// Le temps noyau inclut le temps d'inactivité.
	s.Total = ftSec(kern) + ftSec(user)
	s.Busy = s.Total - ftSec(idle)
	var m memStatusEx
	m.Length = uint32(unsafe.Sizeof(m))
	if r, _, _ := pMemStatus.Call(uintptr(unsafe.Pointer(&m))); r != 0 {
		s.MemTotal, s.MemUsed = m.TotalPhys, m.TotalPhys-m.AvailPhys
	}
	return s, nil
}
