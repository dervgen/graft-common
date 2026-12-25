//go:build windows

package localaudit

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

const (
	winFileAttributeReparse = 0x00000400
	winFileFlagOpenReparse  = 0x00200000
	winFileTypeDisk         = 0x0001
)

func isDiskRegularHandle(h syscall.Handle) bool {
	ft, err := syscall.GetFileType(h)
	if err != nil || ft != winFileTypeDisk {
		return false
	}
	var fi syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &fi); err != nil {
		return false
	}
	return fi.FileAttributes&winFileAttributeReparse == 0 && fi.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0
}

func openAppendNoFollow(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("telemetry path is not a regular file: %s", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_ALWAYS,
		syscall.FILE_ATTRIBUTE_NORMAL|winFileFlagOpenReparse,
		0,
	)
	if err != nil {
		return nil, err
	}
	if !isDiskRegularHandle(h) {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("telemetry path is not a regular file: %s", path)
	}
	f := os.NewFile(uintptr(h), path)
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func openRegularNoFollow(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("telemetry path is not a regular file: %s", path)
	}
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL|winFileFlagOpenReparse,
		0,
	)
	if err != nil {
		return nil, err
	}
	if !isDiskRegularHandle(h) {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("telemetry path is not a regular file: %s", path)
	}
	return os.NewFile(uintptr(h), path), nil
}
