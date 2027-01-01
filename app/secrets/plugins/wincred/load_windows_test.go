//go:build windows

package plugins

import (
	"crypto/rand"
	"errors"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Store only synthetic, session-scoped data, under a fresh target per test.
func sessionCredential(t *testing.T, blob []byte) string {
	t.Helper()
	const persistSession = 1
	name := "AuthTranslator:test-" + rand.Text()
	target, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	entry := credential{
		Type:               credTypeGeneric,
		TargetName:         target,
		CredentialBlob:     unsafe.SliceData(blob),
		CredentialBlobSize: uint32(len(blob)),
		Persist:            persistSession,
	}
	write := advapi32.NewProc("CredWriteW")
	remove := advapi32.NewProc("CredDeleteW")
	if ok, _, err := write.Call(uintptr(unsafe.Pointer(&entry)), 0); ok == 0 {
		t.Fatalf("write test credential: %v", err)
	}
	t.Cleanup(func() {
		if ok, _, err := remove.Call(uintptr(unsafe.Pointer(target)), credTypeGeneric, 0); ok == 0 {
			t.Errorf("delete test credential: %v", err)
		}
	})
	return name
}

func TestLoadWindowsCredential(t *testing.T) {
	if _, err := loadWindowsCredential("invalid\x00target", "raw"); err == nil {
		t.Fatal("accepted an embedded NUL")
	}
	if _, err := loadWindowsCredential("AuthTranslator:test-"+rand.Text(), "raw"); !errors.Is(err, windows.ERROR_NOT_FOUND) {
		t.Fatalf("missing target: %v", err)
	}
	if _, err := loadWindowsCredential(sessionCredential(t, nil), "raw"); err == nil {
		t.Fatal("accepted an empty blob")
	}

	const want = "Hello 世界 🔐"
	name := sessionCredential(t, encodeUTF16LE(want))
	for range 2 {
		got, err := loadWindowsCredential(name, "utf16le")
		if err != nil || got != want {
			t.Fatalf("utf16le read: %q, %v", got, err)
		}
	}

	raw := []byte{0, 0xff, 'x'}
	name = sessionCredential(t, raw)
	if _, err := loadWindowsCredential(name, "utf8"); err == nil {
		t.Fatal("accepted invalid UTF-8")
	}
	if got, err := loadWindowsCredential(name, "raw"); err != nil || got != string(raw) {
		t.Fatalf("raw read: %q, %v", got, err)
	}
}
