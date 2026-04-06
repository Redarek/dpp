//go:build linux

package agent

import (
	"fmt"
	"io/fs"
	"syscall"
	"time"
)

func fileTimes(info fs.FileInfo) (mtime time.Time, atime time.Time, err error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return time.Time{}, time.Time{}, fmt.Errorf("unsupported file stat info")
	}
	mtime = time.Unix(st.Mtim.Sec, st.Mtim.Nsec)
	atime = time.Unix(st.Atim.Sec, st.Atim.Nsec)
	return mtime, atime, nil
}
