//go:build windows

package wxkey

import (
	"crypto/aes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/r266-tech/wx-cli/v2/internal/config"
)

func runImageKey(root string) (*ImageKeyResult, string, error) {
	img, err := scanWindowsImageKey(root)
	if err == nil {
		return img, "", nil
	}
	if _, findErr := FindBinary(); findErr == nil {
		return runImageKeyExternal(root)
	}
	return nil, "", err
}

func scanWindowsImageKey(root string) (*ImageKeyResult, error) {
	root = strings.TrimSpace(root)
	var configuredWxid string
	if cfg, err := config.Load(); err == nil {
		if root == "" {
			root = cfg.DBRoot
		}
		configuredWxid = cfg.Wxid
	}
	if root == "" {
		detected, wxid, err := config.AutoDetectDBRoot()
		if err != nil {
			return nil, fmt.Errorf("detect Windows WeChat DB root for image_key: %w", err)
		}
		root = detected
		if configuredWxid == "" {
			configuredWxid = wxid
		}
	}

	tpl, err := findWindowsImageTemplate(root)
	if err != nil {
		return nil, err
	}
	codes := windowsKVCommCodes()
	wxids := imageWxidCandidates(root, configuredWxid)
	if key, code, ok := matchKVCommImageKey(codes, wxids, tpl.encrypted); ok {
		xor := tpl.xor
		if xor == nil {
			v := int(code & 0xff)
			xor = &v
		}
		return &ImageKeyResult{
			Key:            key,
			XORKey:         xor,
			TemplateFile:   tpl.path,
			TemplateSource: "kvcomm_" + tpl.source,
			Candidates:     len(codes) * len(wxids),
		}, nil
	}
	return nil, fmt.Errorf("no kvcomm image_key verified against %s (%d codes, %d wxid candidates)", tpl.path, len(codes), len(wxids))
}

type imageTemplate struct {
	path      string
	source    string
	encrypted []byte
	xor       *int
}

func findWindowsImageTemplate(root string) (*imageTemplate, error) {
	searchRoot := filepath.Join(root, "msg", "attach")
	if st, err := os.Stat(searchRoot); err != nil || !st.IsDir() {
		searchRoot = root
	}
	var chosen *imageTemplate
	err := filepath.WalkDir(searchRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		name := strings.ToLower(d.Name())
		if !strings.HasSuffix(name, ".dat") {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() < 15+aes.BlockSize || info.Size() > 4<<20 {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil || !isWeChatV4ImageDAT(data) || data[3] != 0x32 {
			return nil
		}
		tpl := &imageTemplate{
			path:      path,
			source:    "dat",
			encrypted: append([]byte(nil), data[15:15+aes.BlockSize]...),
			xor:       imageXORFromDAT(data),
		}
		if strings.HasSuffix(name, "_t.dat") {
			tpl.source = "t.dat"
			chosen = tpl
			return errImageTemplateFound
		}
		if chosen == nil {
			chosen = tpl
		}
		return nil
	})
	if chosen != nil && (err == nil || err == errImageTemplateFound) {
		return chosen, nil
	}
	if err != nil && err != errImageTemplateFound {
		return nil, err
	}
	return nil, fmt.Errorf("no WeChat V4 image .dat found under %s; open an image in WeChat and retry", searchRoot)
}

var errImageTemplateFound = fmt.Errorf("image template found")

func matchKVCommImageKey(codes []uint32, wxids []string, encrypted []byte) (string, uint32, bool) {
	for _, code := range codes {
		for _, wxid := range wxids {
			key := deriveImageKeyFromKVCode(code, wxid)
			if imageKeyDecryptsFirstBlock([]byte(key), encrypted) {
				return key, code, true
			}
		}
	}
	return "", 0, false
}

func imageWxidCandidates(root, configured string) []string {
	leaf := filepath.Base(filepath.Clean(root))
	if strings.EqualFold(leaf, "db_storage") {
		leaf = filepath.Base(filepath.Dir(filepath.Clean(root)))
	}
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		for _, existing := range out {
			if existing == v {
				return
			}
		}
		out = append(out, v)
	}
	add(configured)
	add(leaf)
	add(normalizeImageWxid(leaf))
	add(normalizeImageWxid(configured))
	return out
}

func normalizeImageWxid(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "wxid_") {
		rest := strings.TrimPrefix(raw, "wxid_")
		head, _, _ := strings.Cut(rest, "_")
		if head != "" {
			return "wxid_" + head
		}
	}
	if idx := strings.LastIndex(raw, "_"); idx > 0 {
		suffix := raw[idx+1:]
		if len(suffix) == 4 && isHexString(suffix) {
			return raw[:idx]
		}
	}
	return raw
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func windowsKVCommCodes() []uint32 {
	seen := map[uint32]bool{}
	var codes []uint32
	for _, dir := range windowsKVCommDirs() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			code, ok := kvCommCode(entry.Name())
			if !ok || seen[code] {
				continue
			}
			seen[code] = true
			codes = append(codes, code)
		}
	}
	return codes
}

func windowsKVCommDirs() []string {
	var roots []string
	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
		roots = append(roots, filepath.Join(appData, "Tencent", "xwechat"))
	}
	var dirs []string
	seen := map[string]bool{}
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d == nil || !d.IsDir() {
				return nil
			}
			if !strings.EqualFold(d.Name(), "kvcomm") || seen[path] {
				return nil
			}
			seen[path] = true
			dirs = append(dirs, path)
			return nil
		})
	}
	return dirs
}
