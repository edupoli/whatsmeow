package whatsmeow

import (
	"bytes"
	"testing"
)

func TestPBLenFieldBytes(t *testing.T) {
	key := bytes.Repeat([]byte{0xAB}, 32)
	// field 1 varint (serial=7), field 2 length "smb", field 5 the key.
	msg := []byte{0x08, 0x07, 0x12, 0x03, 's', 'm', 'b', 0x2A, 32}
	msg = append(msg, key...)

	got, err := pbLenFieldBytes(msg, 5)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, key) {
		t.Fatalf("key = %x", got)
	}
	if _, err := pbLenFieldBytes(msg, 9); err == nil {
		t.Fatal("campo inexistente deveria falhar")
	}
}
