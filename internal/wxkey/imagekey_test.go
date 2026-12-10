package wxkey

import (
	"crypto/aes"
	"crypto/md5"
	"encoding/hex"
	"testing"
)

func TestDeriveImageKeyFromKVCode(t *testing.T) {
	sum := md5.Sum([]byte("1abc"))
	want := hex.EncodeToString(sum[:])[:aes.BlockSize]
	got := deriveImageKeyFromKVCode(1, "abc")
	if got != want || len(got) != aes.BlockSize {
		t.Fatalf("deriveImageKeyFromKVCode = %q, want %q", got, want)
	}
}

func TestKVCommCode(t *testing.T) {
	code, ok := kvCommCode("key_30963285_4065599541_1_input.statistic")
	if !ok || code != 30963285 {
		t.Fatalf("code = %d ok=%v", code, ok)
	}
	if _, ok := kvCommCode("key_reportnow_0_input.statistic"); ok {
		t.Fatal("non-numeric code was accepted")
	}
}

func TestImageKeyDecryptsJPEGHeader(t *testing.T) {
	key := []byte("0123456789abcdef")
	plain := []byte{0xff, 0xd8, 0xff, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	enc := make([]byte, aes.BlockSize)
	block.Encrypt(enc, plain)
	if !imageKeyDecryptsFirstBlock(key, enc) {
		t.Fatal("expected the AES key to decrypt a JPEG header")
	}
	if imageKeyDecryptsFirstBlock([]byte("0000000000000000"), enc) {
		t.Fatal("wrong key was accepted")
	}
}
