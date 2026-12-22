//go:build linux || darwin

package diskfree

import (
	"errors"
	"math"
	"syscall"
)

func availableBytes(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	bsize := int64(st.Bsize) //nolint:unconvert // st.Bsize is int32 on darwin and 32-bit Linux
	if bsize <= 0 {
		return 0, errors.New("diskfree: filesystem reported non-positive block size")
	}
	if int64(st.Bavail) <= 0 { //nolint:unconvert // st.Bavail signedness varies across Unix targets
		return 0, nil
	}
	bavail := uint64(st.Bavail) //nolint:unconvert // st.Bavail width varies across Unix targets
	ubsize := uint64(bsize)
	if bavail > math.MaxUint64/ubsize {
		return math.MaxUint64, nil
	}
	return bavail * ubsize, nil
}
