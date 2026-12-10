//go:build windows

package wxkey

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestScanRawKeyLiteralsFindsTargetSalt(t *testing.T) {
	key := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	salt := "ffeeddccbbaa99887766554433221100"
	data := []byte("noise x'" + key + salt + "' tail")
	found := map[string]string{}
	hits := scanRawKeyLiterals(data, map[string]bool{salt: true}, found)
	if hits != 1 {
		t.Fatalf("hits = %d, want 1", hits)
	}
	if got := found[salt]; got != key {
		t.Fatalf("found key = %q, want %q", got, key)
	}
}

func xorEncodePattern(pattern []byte) []byte {
	out := make([]byte, len(pattern))
	for i, b := range pattern {
		out[i] = b ^ wcdbCipherXORMask[i%len(wcdbCipherXORMask)]
	}
	return out
}

func TestScanRawKeyLiteralsFindsXORObfuscatedPattern(t *testing.T) {
	key := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	salt := "fedcba9876543210fedcba9876543210"
	plain := []byte("x'" + key + salt + "'")
	data := append(append(bytes.Repeat([]byte{0x7a}, 17), xorEncodePattern(plain)...), bytes.Repeat([]byte{0xff}, 19)...)
	found := map[string]string{}
	hits := scanRawKeyLiterals(data, map[string]bool{salt: true}, found)
	if hits != 1 {
		t.Fatalf("hits = %d, want 1", hits)
	}
	if got := found[salt]; got != key {
		t.Fatalf("found key = %q, want %q", got, key)
	}
}

func TestScanRawKeyLiteralsXORNormalizesCaseAndDedups(t *testing.T) {
	key := "a1b2c3d4e5f60718a1b2c3d4e5f60718a1b2c3d4e5f60718a1b2c3d4e5f60718"
	salt := "89abcdef0123456789abcdef01234567"
	upper := []byte("x'" + strings.ToUpper(key+salt) + "'")
	data := append(xorEncodePattern(upper), []byte("sepx'"+key+salt+"'")...)
	found := map[string]string{}
	hits := scanRawKeyLiterals(data, map[string]bool{salt: true}, found)
	if hits != 2 {
		t.Fatalf("hits = %d, want 2", hits)
	}
	if got := found[salt]; got != key {
		t.Fatalf("found key = %q, want %q", got, key)
	}
}

func TestScanRawKeyLiteralsXORRejectsInvalidHexAndSuffix(t *testing.T) {
	key := strings.Repeat("ab", 32)
	salt := strings.Repeat("cd", 16)
	valid := []byte("x'" + key + salt + "'")

	badHex := append([]byte(nil), valid...)
	badHex[10] = 'g'
	found := map[string]string{}
	if hits := scanRawKeyLiterals(xorEncodePattern(badHex), map[string]bool{salt: true}, found); hits != 0 || len(found) != 0 {
		t.Fatalf("bad hex hits=%d found=%v", hits, found)
	}

	badSuffix := append([]byte(nil), valid...)
	badSuffix[len(badSuffix)-1] = '"'
	found = map[string]string{}
	if hits := scanRawKeyLiterals(xorEncodePattern(badSuffix), map[string]bool{salt: true}, found); hits != 0 || len(found) != 0 {
		t.Fatalf("bad suffix hits=%d found=%v", hits, found)
	}
}

func TestScanRawKeyLiteralsFindsMixedPlainAndXOR(t *testing.T) {
	key1 := strings.Repeat("11", 32)
	salt1 := strings.Repeat("22", 16)
	key2 := strings.Repeat("33", 32)
	salt2 := strings.Repeat("44", 16)
	data := append([]byte("x'"+key1+salt1+"'"), bytes.Repeat([]byte{0}, 13)...)
	data = append(data, xorEncodePattern([]byte("x'"+key2+salt2+"'"))...)
	found := map[string]string{}
	hits := scanRawKeyLiterals(data, map[string]bool{salt1: true, salt2: true}, found)
	if hits != 2 {
		t.Fatalf("hits = %d, want 2", hits)
	}
	if found[salt1] != key1 || found[salt2] != key2 {
		t.Fatalf("found = %#v", found)
	}
}

func TestScanRawKeyLiteralsIgnoresNonTargetSalt(t *testing.T) {
	key := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	salt := "ffeeddccbbaa99887766554433221100"
	data := []byte("x'" + key + salt + "'")
	found := map[string]string{}
	hits := scanRawKeyLiterals(data, map[string]bool{"00000000000000000000000000000000": true}, found)
	if hits != 0 {
		t.Fatalf("hits = %d, want 0", hits)
	}
	if len(found) != 0 {
		t.Fatalf("found = %v, want empty", found)
	}
}

func TestWindowsKeyScanTimeoutEnv(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  time.Duration
	}{
		{name: "duration", value: "1500ms", want: 1500 * time.Millisecond},
		{name: "seconds", value: "7", want: 7 * time.Second},
		{name: "disabled", value: "-1", want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("WECHAT_CLI_KEY_SCAN_TIMEOUT", tt.value)
			if got := windowsKeyScanTimeout(); got != tt.want {
				t.Fatalf("windowsKeyScanTimeout = %s, want %s", got, tt.want)
			}
		})
	}
}
