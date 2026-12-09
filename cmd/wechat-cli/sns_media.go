package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Moments pictures are not on disk: a post carries a Tencent CDN address, a
// token and, for an encrypted picture (enc_idx 1), the seed of the ISAAC-64
// keystream it is XORed with. With media=true a read downloads each picture
// the way WeChat does and keeps it as media-cache/<account>/sns/<tid>/<n>.<ext>,
// n being the picture's place in the post, so a post's folder is its pictures
// in order. Later reads return that path without touching the network.
//
// The address comes from the poster, so only the Moments CDN hosts are
// contacted, a redirect may only lead to another of them, and what comes back
// must be a picture of the post's shape. --strict-read-only downloads nothing.

const (
	snsMediaMaxBytes = 30 << 20
	snsMediaBudget   = 60 * time.Second
	snsMediaWorkers  = 8
)

var (
	snsTIDRE  = regexp.MustCompile(`^[0-9]{1,20}$`)
	snsHostRE = regexp.MustCompile(`^([a-z0-9]*mmsns\.qpic\.cn|mmsns\.[a-z0-9]+\.wechat\.com)$`)
	// snsHostAllowed and snsHTTPClient are swapped in tests to reach a local server.
	snsHostAllowed = func(host string) bool { return snsHostRE.MatchString(strings.ToLower(host)) }
	snsHTTPClient  = &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || !snsHostAllowed(req.URL.Hostname()) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	errSnsRejected = errors.New("moments picture rejected")
)

// parseSnsTIDs reads the comma-separated post ids of the tid argument. A tid
// is an unsigned 64-bit number that sns.db stores as a signed one.
func parseSnsTIDs(raw string) ([]int64, error) {
	var out []int64
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("tid %q is not a Moments post id", part)
		}
		out = append(out, int64(n))
	}
	return out, nil
}

func (s *server) snsMediaDir() (string, error) {
	dir, err := s.mediaDecodeCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "sns"), nil
}

func cachedSnsImage(dir, tid string, n int) string {
	for _, ext := range []string{"jpg", "png", "gif", "webp"} {
		path := filepath.Join(dir, tid, strconv.Itoa(n)+"."+ext)
		if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
			return path
		}
	}
	return ""
}

func (p *snsPost) warn(code string) {
	for _, w := range p.Warnings {
		if w == code {
			return
		}
	}
	p.Warnings = append(p.Warnings, code)
}

// attachSnsMedia sets path on every picture already on this machine and, when
// fetch is set, downloads the rest within this call's budget. A picture left
// without a path is explained by a warning on its post: sns_media_pending
// (read again), sns_media_unavailable (the CDN no longer serves it),
// sns_media_fetch_disabled (strict read-only) or sns_video_not_supported.
func (s *server) attachSnsMedia(posts []*snsPost, fetch bool) {
	dir, err := s.snsMediaDir()
	if err != nil {
		return
	}
	type job struct {
		post *snsPost
		n    int
		warn string
	}
	var jobs []*job
	for _, p := range posts {
		if !snsTIDRE.MatchString(p.TID) {
			continue
		}
		for i := range p.Media {
			m := &p.Media[i]
			if m.Type != "image" {
				if fetch {
					p.warn("sns_video_not_supported")
				}
				continue
			}
			if m.Path = cachedSnsImage(dir, p.TID, i+1); m.Path == "" && fetch {
				jobs = append(jobs, &job{post: p, n: i + 1})
			}
		}
	}
	if len(jobs) == 0 {
		return
	}
	if strictReadOnlyMode() {
		for _, j := range jobs {
			j.post.warn("sns_media_fetch_disabled")
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), snsMediaBudget)
	defer cancel()
	work := make(chan *job)
	var wg sync.WaitGroup
	for i := 0; i < snsMediaWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range work {
				m := &j.post.Media[j.n-1]
				data, ext, err := fetchSnsImage(ctx, m)
				if err == nil {
					m.Path, err = writeMediaCacheFile(filepath.Join(dir, j.post.TID, strconv.Itoa(j.n)+"."+ext), data)
				}
				switch {
				case err == nil:
				case errors.Is(err, errSnsRejected):
					j.warn = "sns_media_unavailable"
				default: // out of time or offline: the next read tries again
					j.warn = "sns_media_pending"
				}
			}
		}()
	}
	for _, j := range jobs {
		work <- j
	}
	close(work)
	wg.Wait()
	for _, j := range jobs {
		if j.warn != "" {
			j.post.warn(j.warn)
		}
	}
}

// fetchSnsImage downloads one picture and returns its bytes and extension.
func fetchSnsImage(ctx context.Context, m *snsMedia) ([]byte, string, error) {
	src := m.snsMediaSource
	if src == nil {
		return nil, "", fmt.Errorf("%w: no source", errSnsRejected)
	}
	u, err := url.Parse(src.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !snsHostAllowed(u.Hostname()) {
		return nil, "", fmt.Errorf("%w: host not allowed", errSnsRejected)
	}
	if q := u.Query(); src.URLToken != "" && !q.Has("token") {
		q.Set("token", src.URLToken)
		q.Set("idx", "1")
		u.RawQuery = q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := snsHTTPClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode >= 500 {
			return nil, "", fmt.Errorf("moments picture: http %d", resp.StatusCode)
		}
		return nil, "", fmt.Errorf("%w: http %d", errSnsRejected, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, snsMediaMaxBytes+1))
	if err != nil {
		return nil, "", err
	}
	if len(data) == 0 || len(data) > snsMediaMaxBytes {
		return nil, "", fmt.Errorf("%w: size %d", errSnsRejected, len(data))
	}
	if src.URLEncIdx == "1" {
		seed, err := strconv.ParseUint(src.URLKey, 10, 64)
		if err != nil {
			return nil, "", fmt.Errorf("%w: no key", errSnsRejected)
		}
		isaac64XOR(data, seed)
	}
	ext := stickerImageExt(data)
	if ext == "" {
		return nil, "", fmt.Errorf("%w: not a picture", errSnsRejected)
	}
	// The CDN may serve a scaled copy, rounded by a pixel; the shape must
	// still be the post's. WebP has no decoder here and passes on its header.
	if cfg, _, err := image.DecodeConfig(bytes.NewReader(data)); err == nil && m.Width > 0 && m.Height > 0 {
		if d := cfg.Width*m.Height - cfg.Height*m.Width; d*100 > m.Width*m.Height || -d*100 > m.Width*m.Height {
			return nil, "", fmt.Errorf("%w: shape %dx%d", errSnsRejected, cfg.Width, cfg.Height)
		}
	}
	return data, ext, nil
}

// isaac64XOR XORs data in place with the ISAAC-64 keystream of seed, each
// 64-bit output taken big-endian, as WeChat does for Moments pictures.
func isaac64XOR(data []byte, seed uint64) {
	var mm, rsl [256]uint64
	var aa, bb, cc uint64
	mix := func(v *[8]uint64) {
		v[0] -= v[4]
		v[5] ^= v[7] >> 9
		v[7] += v[0]
		v[1] -= v[5]
		v[6] ^= v[0] << 9
		v[0] += v[1]
		v[2] -= v[6]
		v[7] ^= v[1] >> 23
		v[1] += v[2]
		v[3] -= v[7]
		v[0] ^= v[2] << 15
		v[2] += v[3]
		v[4] -= v[0]
		v[1] ^= v[3] >> 14
		v[3] += v[4]
		v[5] -= v[1]
		v[2] ^= v[4] << 20
		v[4] += v[5]
		v[6] -= v[2]
		v[3] ^= v[5] >> 17
		v[5] += v[6]
		v[7] -= v[3]
		v[4] ^= v[6] << 14
		v[6] += v[7]
	}
	generate := func() {
		cc++
		a, b := aa, bb+cc
		for i := 0; i < 256; i++ {
			x := mm[i]
			switch i & 3 {
			case 0:
				a = ^(a ^ a<<21)
			case 1:
				a ^= a >> 5
			case 2:
				a ^= a << 12
			case 3:
				a ^= a >> 33
			}
			a += mm[(i+128)&255]
			y := mm[(x>>3)&255] + a + b
			mm[i] = y
			b = mm[(y>>11)&255] + x
			rsl[i] = b
		}
		aa, bb = a, b
	}
	var state [8]uint64
	for i := range state {
		state[i] = 0x9e3779b97f4a7c13
	}
	for i := 0; i < 4; i++ {
		mix(&state)
	}
	rsl[0] = seed
	for _, source := range []*[256]uint64{&rsl, &mm} {
		for i := 0; i < 256; i += 8 {
			for j := range state {
				state[j] += source[i+j]
			}
			mix(&state)
			copy(mm[i:i+8], state[:])
		}
	}
	generate()
	cnt := 256
	var block [8]byte
	for off := 0; off < len(data); off += 8 {
		if cnt == 0 {
			generate()
			cnt = 256
		}
		cnt--
		binary.BigEndian.PutUint64(block[:], rsl[cnt])
		for i := 0; i < 8 && off+i < len(data); i++ {
			data[off+i] ^= block[i]
		}
	}
}
