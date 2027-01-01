//go:build windows

package plugins

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const credTypeGeneric = 1

type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

var (
	advapi32  = windows.NewLazySystemDLL("advapi32.dll")
	procReadW = advapi32.NewProc("CredReadW")
	procFree  = advapi32.NewProc("CredFree")
)

func loadWindowsCredential(targetName, mode string) (string, error) {
	target, err := windows.UTF16PtrFromString(targetName)
	if err != nil {
		return "", err
	}

	// CredReadW returns one allocation owned by Windows, including the blob.
	var cred *credential
	r1, _, callErr := procReadW.Call(
		uintptr(unsafe.Pointer(target)),
		uintptr(credTypeGeneric),
		0,
		uintptr(unsafe.Pointer(&cred)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("credread failed: %w", callErr)
	}
	defer procFree.Call(uintptr(unsafe.Pointer(cred)))

	if cred.CredentialBlob == nil || cred.CredentialBlobSize == 0 {
		return "", fmt.Errorf("credential has no secret data")
	}

	blob := unsafe.Slice(cred.CredentialBlob, cred.CredentialBlobSize)
	defer clear(blob)
	return decodeCredentialBlob(blob, mode)
}
