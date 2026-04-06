//go:build darwin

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
	mtime = time.Unix(st.Mtimespec.Sec, st.Mtimespec.Nsec)
	atime = time.Unix(st.Atimespec.Sec, st.Atimespec.Nsec)
	return mtime, atime, nil
}
