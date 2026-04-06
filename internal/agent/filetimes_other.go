//go:build !darwin && !linux

package agent

import (
	"io/fs"
	"time"
)

func fileTimes(info fs.FileInfo) (mtime time.Time, atime time.Time, err error) {
	mtime = info.ModTime()
	atime = mtime
	return mtime, atime, nil
}
