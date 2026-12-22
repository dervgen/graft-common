//go:build windows

package workspace

import (
	"fmt"
	"os"
	"syscall"
)

const (
	winFileAttributeReparse = 0x00000400
	winFileFlagOpenReparse  = 0x00200000
	winFileTypeDisk         = 0x0001
)

func openRegularNoFollowInRoot(root *os.Root, cleaned, displayPath string) (*os.File, error) {
	f, err := root.Open(cleaned)
	if err != nil {
		return nil, wrapRootError(err, displayPath)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.IsDir() {
		_ = f.Close()
		return nil, fmt.Errorf("workspace: %q is a directory", displayPath)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrPathEscape, displayPath)
	}
	return f, nil
}

func openFileNoFollowNonBlock(target string) (*os.File, error) {
	info, err := os.Lstat(target)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrPathEscape, target)
	}
	p, err := syscall.UTF16PtrFromString(target)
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
	ft, ftErr := syscall.GetFileType(h)
	var fi syscall.ByHandleFileInformation
	infoErr := syscall.GetFileInformationByHandle(h, &fi)
	if ftErr != nil || infoErr != nil || ft != winFileTypeDisk ||
		fi.FileAttributes&winFileAttributeReparse != 0 ||
		fi.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = syscall.CloseHandle(h)
		if infoErr != nil {
			return nil, infoErr
		}
		if ftErr != nil {
			return nil, ftErr
		}
		return nil, fmt.Errorf("%w: symlink/reparse point or non-disk handle refused at %q", ErrPathEscape, target)
	}
	return os.NewFile(uintptr(h), target), nil
}
