package main

// Lecture des processus sous Linux (/proc) : sert aux tests de l'enregistreur.

import (
	"bufio"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

func init() {
	snapProcs = linuxProcs
	snapSystem = linuxSys
}

var linUsers = map[string]string{}

func linuxProcs() ([]procSnap, bool, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, false, err
	}
	var out []procSnap
	part := false
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join("/proc", e.Name())
		st, err := os.ReadFile(filepath.Join(dir, "stat"))
		if err != nil {
			continue
		}
		s := string(st)
		i, j := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if i < 0 || j < i {
			continue
		}
		f := strings.Fields(s[j+2:])
		if len(f) < 22 {
			continue
		}
		ut, _ := strconv.ParseFloat(f[11], 64)
		stt, _ := strconv.ParseFloat(f[12], 64)
		start, _ := strconv.ParseInt(f[19], 10, 64)
		rss, _ := strconv.ParseUint(f[21], 10, 64)
		p := procSnap{PID: uint32(pid), Name: s[i+1 : j], CPU: (ut + stt) / 100, WS: rss * uint64(os.Getpagesize()), Start: start}
		if fi, err := os.Stat(dir); err == nil {
			if uid := statUID(fi); uid != "" {
				if n, ok := linUsers[uid]; ok {
					p.User = n
				} else if u, err := user.LookupId(uid); err == nil {
					linUsers[uid], p.User = u.Username, u.Username
				}
			}
		}
		if b, err := os.ReadFile(filepath.Join(dir, "io")); err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(l, "read_bytes:") || strings.HasPrefix(l, "write_bytes:") {
					v, _ := strconv.ParseUint(strings.TrimSpace(l[strings.IndexByte(l, ':')+1:]), 10, 64)
					p.IO += v
				}
			}
		} else {
			part = true
		}
		out = append(out, p)
	}
	return out, part, nil
}

func linuxSys() (sysSnap, error) {
	var s sysSnap
	f, err := os.Open("/proc/stat")
	if err != nil {
		return s, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if sc.Scan() {
		fl := strings.Fields(sc.Text())
		for i, v := range fl[1:] {
			x, _ := strconv.ParseFloat(v, 64)
			s.Total += x / 100
			if i != 3 && i != 4 {
				s.Busy += x / 100
			}
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var tot, av uint64
		for _, l := range strings.Split(string(b), "\n") {
			fl := strings.Fields(l)
			if len(fl) < 2 {
				continue
			}
			v, _ := strconv.ParseUint(fl[1], 10, 64)
			switch fl[0] {
			case "MemTotal:":
				tot = v * 1024
			case "MemAvailable:":
				av = v * 1024
			}
		}
		s.MemTotal, s.MemUsed = tot, tot-av
	}
	return s, nil
}
