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

	"github.com/r266-tech/wx-cli/v2/internal/filelock"
)

// Moments pictures and videos are not on disk: a post carries a Tencent CDN
// address, a token and the seed of the ISAAC-64 keystream the file is XORed
// with (all of a picture, the first 128 KB of a video). With media=true a read
// downloads them the way WeChat does and keeps them under
// media-cache/<account>/sns/<tid>/ as <n>.<ext>, <n>.mp4 and <n>.cover.<ext>,
// n being the item's place in the post, so a post's folder is its media in
// order. Later reads return those paths without touching the network; a video
// still on its way is <n>.mp4.part.
//
// The address comes from the poster, so only the Moments CDN hosts are
// contacted, a redirect may only lead to another of them, and what comes back
// must be a picture of the post's shape or an MP4. --strict-read-only
// downloads nothing.

const (
	snsImageMaxBytes  = 30 << 20
	snsVideoMaxBytes  = 512 << 20
	snsVideoEncrypted = 0x20000
	snsMediaBudget    = 120 * time.Second
	snsMediaWorkers   = 8
	// The video CDN answers 400 "sns illegal ua" to anything else.
	snsUserAgent = "MicroMessenger Client"
)

var (
	snsTIDRE  = regexp.MustCompile(`^[0-9]{1,20}$`)
	snsHostRE = regexp.MustCompile(`^(` +
		`[a-z0-9]*mmsns\.qpic\.cn|mmsns\.[a-z0-9]+\.wechat\.com|` + // pictures
		`[a-z0-9]*sns\.video\.qq\.com|vweixinthumb\.tc\.qq\.com|[a-z0-9]*snsvideo\.[a-z0-9]+\.wechat\.com` + // videos and their covers
		`)$`)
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
	errSnsRejected = errors.New("moments media rejected")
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

// cachedSnsFile finds <stem>.<ext> for the first ext that exists.
func cachedSnsFile(stem string, exts ...string) string {
	for _, ext := range exts {
		path := stem + "." + ext
		if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
			return path
		}
	}
	return ""
}

var snsImageExts = []string{"jpg", "png", "gif", "webp"}

func (p *snsPost) warn(code string) {
	for _, w := range p.Warnings {
		if w == code {
			return
		}
	}
	p.Warnings = append(p.Warnings, code)
}

// snsRemote is one file on the CDN and the keystream seeds it may be XORed with.
type snsRemote struct {
	url, token string
	seeds      []uint64
}

func snsSeeds(keys ...string) []uint64 {
	var out []uint64
	for _, key := range keys {
		if n, err := strconv.ParseUint(key, 10, 64); err == nil && n != 0 {
			out = append(out, n)
		}
	}
	return out
}

func snsURLAllowed(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && snsHostAllowed(u.Hostname())
}

// picture is where a picture, or a video's cover, is downloaded from. A shared
// link's url is the link itself; what the feed shows for it is the thumb.
func (src *snsMediaSource) picture(video bool) snsRemote {
	if !video && snsURLAllowed(src.URL) {
		return snsRemote{url: src.URL, token: src.URLToken, seeds: snsSeeds(src.URLKey, src.EncKey)}
	}
	return snsRemote{url: src.Thumb, token: src.ThumbToken, seeds: snsSeeds(src.ThumbKey, src.EncKey)}
}

func (src *snsMediaSource) video() snsRemote {
	return snsRemote{url: src.URL, token: src.URLToken, seeds: snsSeeds(src.EncKey, src.URLKey)}
}

// attachSnsMedia sets path (and cover_path for a video) on everything already
// on this machine and, when fetch is set, downloads the rest within this
// call's budget. Anything left without a path is explained by a warning on
// its post: sns_media_pending (read again), sns_media_unavailable (the CDN
// does not serve it) or sns_media_fetch_disabled (strict read-only).
func (s *server) attachSnsMedia(posts []*snsPost, fetch bool) {
	dir, err := s.snsMediaDir()
	if err != nil {
		return
	}
	type job struct {
		post  *snsPost
		m     *snsMedia
		stem  string
		cover bool
	}
	var pictures, videos []*job
	for _, p := range posts {
		if !snsTIDRE.MatchString(p.TID) {
			continue
		}
		for i := range p.Media {
			m := &p.Media[i]
			stem := filepath.Join(dir, p.TID, strconv.Itoa(i+1))
			if m.Type == "video" {
				if m.Path = cachedSnsFile(stem, "mp4"); m.Path == "" && fetch {
					videos = append(videos, &job{post: p, m: m, stem: stem})
				}
				if m.CoverPath = cachedSnsFile(stem+".cover", snsImageExts...); m.CoverPath == "" && fetch {
					pictures = append(pictures, &job{post: p, m: m, stem: stem + ".cover", cover: true})
				}
			} else if m.Path = cachedSnsFile(stem, snsImageExts...); m.Path == "" && fetch {
				pictures = append(pictures, &job{post: p, m: m, stem: stem})
			}
		}
	}
	if len(pictures)+len(videos) == 0 {
		return
	}
	if strictReadOnlyMode() {
		for _, j := range append(pictures, videos...) {
			j.post.warn("sns_media_fetch_disabled")
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), snsMediaBudget)
	defer cancel()
	// A definite answer from the CDN is final; running out of time or being
	// offline is not, and the next read tries again.
	var mu sync.Mutex
	failed := func(j *job, err error) {
		code := "sns_media_pending"
		if errors.Is(err, errSnsRejected) {
			code = "sns_media_unavailable"
		}
		mu.Lock()
		j.post.warn(code)
		mu.Unlock()
	}

	// Pictures and covers are small: several at a time.
	work := make(chan *job)
	var wg sync.WaitGroup
	for i := 0; i < snsMediaWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range work {
				path, err := "", errSnsRejected
				if src := j.m.snsMediaSource; src != nil {
					path, err = fetchSnsPicture(ctx, src.picture(j.cover), j.m, j.stem)
				}
				switch {
				case err != nil:
					failed(j, err)
				case j.cover:
					j.m.CoverPath = path
				default:
					j.m.Path = path
				}
			}
		}()
	}
	for _, j := range pictures {
		work <- j
	}
	close(work)
	wg.Wait()
	if len(videos) == 0 {
		return
	}

	// Videos are large and resume from a partial file, so one at a time, and
	// one process at a time: a second reader waits, then finds them done.
	unlock, err := filelock.Acquire(filepath.Join(dir, ".videos.lock"))
	if err != nil {
		for _, j := range videos {
			failed(j, err)
		}
		return
	}
	defer unlock()
	for _, j := range videos {
		if j.m.Path = cachedSnsFile(j.stem, "mp4"); j.m.Path != "" {
			continue
		}
		path, err := "", errSnsRejected
		if src := j.m.snsMediaSource; src != nil {
			path, err = fetchSnsVideo(ctx, src.video(), j.stem+".mp4")
		}
		if err != nil {
			failed(j, err)
			continue
		}
		j.m.Path = path
	}
}

// openSnsRemote starts the download of one file from the Moments CDN, from
// byte offset on. The answer is 200 (the whole file) or 206 (the rest of it).
func openSnsRemote(ctx context.Context, r snsRemote, offset int64) (*http.Response, error) {
	if !snsURLAllowed(r.url) {
		return nil, fmt.Errorf("%w: host not allowed", errSnsRejected)
	}
	u, _ := url.Parse(r.url)
	if q := u.Query(); r.token != "" && !q.Has("token") {
		q.Set("token", r.token)
		q.Set("idx", "1")
		u.RawQuery = q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", snsUserAgent)
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	resp, err := snsHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusOK, resp.StatusCode == http.StatusPartialContent && offset > 0:
		return resp, nil
	case resp.StatusCode >= 500, resp.StatusCode == http.StatusRequestedRangeNotSatisfiable:
		resp.Body.Close()
		return nil, fmt.Errorf("moments media: http %d", resp.StatusCode)
	}
	resp.Body.Close()
	return nil, fmt.Errorf("%w: http %d", errSnsRejected, resp.StatusCode)
}

// decryptSns returns head as it is when it already is what is wanted, else
// the first seed's plaintext that is. plain reports whether bytes are wanted.
func decryptSns(data []byte, seeds []uint64, plain func([]byte) bool) bool {
	if plain(data) {
		return true
	}
	for _, seed := range seeds {
		isaac64XOR(data, seed)
		if plain(data) {
			return true
		}
		isaac64XOR(data, seed)
	}
	return false
}

// fetchSnsPicture downloads one picture to <stem>.<ext> and returns the path.
func fetchSnsPicture(ctx context.Context, r snsRemote, m *snsMedia, stem string) (string, error) {
	resp, err := openSnsRemote(ctx, r, 0)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, snsImageMaxBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) == 0 || len(data) > snsImageMaxBytes {
		return "", fmt.Errorf("%w: size %d", errSnsRejected, len(data))
	}
	if !decryptSns(data, r.seeds, func(b []byte) bool { return stickerImageExt(b) != "" }) {
		return "", fmt.Errorf("%w: not a picture", errSnsRejected)
	}
	// The CDN may serve a scaled copy, rounded by a pixel; the shape must
	// still be the post's. WebP has no decoder here and passes on its header.
	// A shared link's thumbnail can declare a nonsense size; that is not checked.
	if cfg, _, err := image.DecodeConfig(bytes.NewReader(data)); err == nil && m.Width > 0 && m.Height > 0 && m.Width < 1<<16 && m.Height < 1<<16 {
		if d := cfg.Width*m.Height - cfg.Height*m.Width; d*100 > m.Width*m.Height || -d*100 > m.Width*m.Height {
			return "", fmt.Errorf("%w: shape %dx%d", errSnsRejected, cfg.Width, cfg.Height)
		}
	}
	return writeMediaCacheFile(stem+"."+stickerImageExt(data), data)
}

func isMP4(head []byte) bool {
	return len(head) >= 12 && string(head[4:8]) == "ftyp"
}

// fetchSnsVideo downloads one video to dst and returns dst. The bytes go to
// dst+".part" with the first 128 KB already decrypted, so a download that is
// cut off continues from there on the next read instead of starting over.
func fetchSnsVideo(ctx context.Context, r snsRemote, dst string) (string, error) {
	part := dst + ".part"
	var have int64
	if st, err := os.Stat(part); err == nil && st.Mode().IsRegular() && st.Size() >= snsVideoEncrypted {
		have = st.Size()
	}
	resp, err := openSnsRemote(ctx, r, have)
	if err != nil {
		if !errors.Is(err, errSnsRejected) && have > 0 && ctx.Err() == nil {
			_ = os.Remove(part) // a range the CDN will not serve: start over next time
		}
		return "", err
	}
	defer resp.Body.Close()
	total := resp.ContentLength
	if resp.StatusCode == http.StatusPartialContent {
		var start, end int64
		if n, _ := fmt.Sscanf(resp.Header.Get("Content-Range"), "bytes %d-%d/%d", &start, &end, &total); n != 3 || start != have {
			_ = os.Remove(part)
			return "", fmt.Errorf("moments video: unexpected range %q", resp.Header.Get("Content-Range"))
		}
	} else {
		have = 0
	}
	if total > snsVideoMaxBytes {
		return "", fmt.Errorf("%w: size %d", errSnsRejected, total)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return "", err
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_APPEND
	if have == 0 {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(part, flags, 0o600)
	if err != nil {
		return "", err
	}
	if have == 0 {
		head := make([]byte, snsVideoEncrypted)
		n, err := io.ReadFull(resp.Body, head)
		if head = head[:n]; err != nil && err != io.ErrUnexpectedEOF && err != io.EOF || int64(n) < min(snsVideoEncrypted, total) {
			f.Close()
			_ = os.Remove(part)
			return "", fmt.Errorf("moments video: cut off after %d bytes", n)
		}
		if !decryptSns(head, r.seeds, isMP4) {
			f.Close()
			_ = os.Remove(part)
			return "", fmt.Errorf("%w: not an MP4", errSnsRejected)
		}
		if _, err := f.Write(head); err != nil {
			f.Close()
			return "", err
		}
		have = int64(n)
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, snsVideoMaxBytes+1-have))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if have += n; err != nil {
		return "", err
	}
	if have > snsVideoMaxBytes {
		_ = os.Remove(part)
		return "", fmt.Errorf("%w: larger than %d bytes", errSnsRejected, snsVideoMaxBytes)
	}
	if total >= 0 && have != total {
		return "", fmt.Errorf("moments video: %d of %d bytes", have, total)
	}
	if err := os.Rename(part, dst); err != nil {
		return "", err
	}
	return dst, nil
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
