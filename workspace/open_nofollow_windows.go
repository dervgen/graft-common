//go:build windows

package workspace

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	winFileAttributeReparse   = 0x00000400
	winFileFlagOpenReparse    = 0x00200000
	winFileFlagBackupSemantic = 0x02000000
	winFileTypeDisk           = 0x0001
	winVolumeNameDOS          = 0x0
)

var (
	modKernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procGetFinalPathNameByHandle = modKernel32.NewProc("GetFinalPathNameByHandleW")
)

func getFinalPathNameByHandle(h syscall.Handle) (string, error) {
	buf := make([]uint16, 260)
	for {
		r1, _, err := procGetFinalPathNameByHandle.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			uintptr(winVolumeNameDOS),
		)
		n := int(r1)
		if n == 0 {
			if err != nil && !errors.Is(err, syscall.Errno(0)) {
				return "", err
			}
			return "", syscall.EINVAL
		}
		if n < len(buf) {
			return syscall.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n+1)
	}
}

func openRegularNoFollowInRoot(root *os.Root, cleaned, displayPath string) (*os.File, error) {
	rootFile, err := root.Open(".")
	if err != nil {
		return nil, wrapRootError(err, displayPath)
	}
	finalRoot, err := getFinalPathNameByHandle(syscall.Handle(rootFile.Fd()))
	_ = rootFile.Close()
	if err != nil {
		return nil, wrapRootError(err, displayPath)
	}

	rootPrefix := strings.TrimRight(finalRoot, `\`) + `\`
	expectedRel := filepath.FromSlash(cleaned)
	target := rootPrefix + expectedRel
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
		syscall.FILE_ATTRIBUTE_NORMAL|winFileFlagOpenReparse|winFileFlagBackupSemantic,
		0,
	)
	if err != nil {
		return nil, wrapRootError(&os.PathError{Op: "open", Path: displayPath, Err: err}, displayPath)
	}

	ft, ftErr := syscall.GetFileType(h)
	var fi syscall.ByHandleFileInformation
	infoErr := syscall.GetFileInformationByHandle(h, &fi)
	if infoErr != nil || ftErr != nil {
		_ = syscall.CloseHandle(h)
		if infoErr != nil {
			return nil, infoErr
		}
		return nil, ftErr
	}
	if fi.FileAttributes&winFileAttributeReparse != 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("%w: symlink/reparse point refused at %q", ErrPathEscape, displayPath)
	}
	if fi.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("workspace: %q is a directory", displayPath)
	}
	if ft != winFileTypeDisk {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("%w: non-disk handle refused at %q", ErrPathEscape, displayPath)
	}

	finalFile, pathErr := getFinalPathNameByHandle(h)
	if pathErr != nil {
		_ = syscall.CloseHandle(h)
		return nil, pathErr
	}
	if len(finalFile) <= len(rootPrefix) || !strings.EqualFold(finalFile[:len(rootPrefix)], rootPrefix) {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("%w: resolved path escapes root for %q", ErrPathEscape, displayPath)
	}
	if !strings.EqualFold(finalFile[len(rootPrefix):], expectedRel) {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("%w: symlink or reparse component traversed for %q", ErrPathEscape, displayPath)
	}
	return os.NewFile(uintptr(h), target), nil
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
