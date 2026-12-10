package wxkey

import (
	"crypto/aes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// deriveImageKeyFromKVCode matches wxkey's on-disk image key:
// the first 16 hex chars of MD5(decimalCode + wxid), used as raw ASCII.
func deriveImageKeyFromKVCode(code uint32, wxid string) string {
	sum := md5.Sum([]byte(fmt.Sprintf("%d%s", code, wxid)))
	return hex.EncodeToString(sum[:])[:aes.BlockSize]
}

func kvCommCode(name string) (uint32, bool) {
	rest, ok := strings.CutPrefix(name, "key_")
	if !ok {
		return 0, false
	}
	codeText, _, ok := strings.Cut(rest, "_")
	if !ok {
		return 0, false
	}
	code, err := strconv.ParseUint(codeText, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(code), true
}

func imageKeyDecryptsFirstBlock(key, encrypted []byte) bool {
	if len(key) < aes.BlockSize || len(encrypted) < aes.BlockSize {
		return false
	}
	block, err := aes.NewCipher(key[:aes.BlockSize])
	if err != nil {
		return false
	}
	decoded := make([]byte, aes.BlockSize)
	block.Decrypt(decoded, encrypted[:aes.BlockSize])
	return hasImageMagic(decoded)
}

func hasImageMagic(data []byte) bool {
	return bytesHasPrefix(data, []byte{0xff, 0xd8, 0xff}) ||
		bytesHasPrefix(data, []byte{0x89, 0x50, 0x4e, 0x47}) ||
		bytesHasPrefix(data, []byte("wxgf"))
}

func bytesHasPrefix(data, prefix []byte) bool {
	return len(data) >= len(prefix) && string(data[:len(prefix)]) == string(prefix)
}

func isWeChatV4ImageDAT(data []byte) bool {
	if len(data) < 15+aes.BlockSize {
		return false
	}
	if data[0] != 0x07 || data[1] != 0x08 || data[2] != 0x56 || data[4] != 0x08 || data[5] != 0x07 {
		return false
	}
	if data[3] != 0x31 && data[3] != 0x32 {
		return false
	}
	return binary.LittleEndian.Uint32(data[6:10]) > 0
}

func imageXORFromDAT(data []byte) *int {
	if !isWeChatV4ImageDAT(data) {
		return nil
	}
	xorSize := binary.LittleEndian.Uint32(data[10:14])
	if xorSize < 2 || uint32(len(data)) < 15+xorSize {
		return nil
	}
	tail := data[len(data)-int(xorSize):]
	k0 := int(tail[len(tail)-2] ^ 0xff)
	k1 := int(tail[len(tail)-1] ^ 0xd9)
	if k0 != k1 {
		return nil
	}
	return &k0
}
