package tokenbox

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestRecordProtection(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("accepted invalid key")
	}
	key := bytes.Repeat([]byte{0x45}, 32)
	id := sha256.Sum256(key)
	box, err := New(key)
	if err != nil || box.ID != hex.EncodeToString(id[:]) || !bytes.Equal(key, make([]byte, 32)) {
		t.Fatal("incorrect key setup", err)
	}
	plain := []byte("synthetic credential")
	record := box.Seal(plain)
	if len(record) != len(plain)+Overhead || record == box.Seal(plain) {
		t.Fatal("missing fresh nonce")
	}
	if got, err := box.Open(record); err != nil || !bytes.Equal(got, plain) {
		t.Fatal("cannot read record", err)
	}
	box.ID = "different"
	if _, err := box.Open(record); err == nil {
		t.Fatal("record not bound to its ID")
	}
}

func TestDigestBindsFieldBoundaries(t *testing.T) {
	base := Digest("a\x00b", "c")
	if len(base) != 32 || !bytes.Equal(base, Digest("a\x00b", "c")) {
		t.Fatal("missing stable 256-bit key")
	}
	for _, alternate := range [][]string{{"a", "b\x00c"}, {"a\x00", "bc"}, {"c", "a\x00b"}, {"a\x00b", "c", ""}} {
		if bytes.Equal(base, Digest(alternate...)) {
			t.Error("ambiguous field encoding")
		}
	}
}
