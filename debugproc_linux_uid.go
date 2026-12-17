//go:build linux

package main

import (
	"os"
	"strconv"
	"syscall"
)

func statUID(fi os.FileInfo) string {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return strconv.FormatUint(uint64(st.Uid), 10)
	}
	return ""
}
