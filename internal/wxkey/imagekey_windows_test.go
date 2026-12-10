//go:build windows

package wxkey

import (
	"crypto/aes"
	"os"
	"testing"
)

func TestWindowsImageKeyFromLocalAccount(t *testing.T) {
	if os.Getenv("WECHAT_CLI_IMAGE_KEY_LIVE") != "1" {
		t.Skip("set WECHAT_CLI_IMAGE_KEY_LIVE=1 to verify against the local WeChat account")
	}
	root := os.Getenv("WECHAT_CLI_DB_ROOT")
	img, err := scanWindowsImageKey(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(img.Key) != aes.BlockSize {
		t.Fatalf("image key length = %d, want %d", len(img.Key), aes.BlockSize)
	}
	if img.TemplateSource == "" {
		t.Fatal("missing template source")
	}
}
