package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Keystreams taken from the reference decoder that reads real Moments pictures.
func TestIsaac64XORMatchesReferenceKeystream(t *testing.T) {
	for _, c := range []struct {
		seed uint64
		in   []byte
		want string
	}{
		{12345678901234567890, make([]byte, 20), "8e1f4d02e4e6dc4f1db39f5849c4c715ed1c7501"},
		{7, []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, "9e0717c164996eca60f799"},
	} {
		data := append([]byte(nil), c.in...)
		isaac64XOR(data, c.seed)
		if got := hex.EncodeToString(data); got != c.want {
			t.Fatalf("seed %d: keystream %s, want %s", c.seed, got, c.want)
		}
		isaac64XOR(data, c.seed)
		if !bytes.Equal(data, c.in) {
			t.Fatalf("seed %d: XOR twice did not restore the input", c.seed)
		}
	}
}

func TestParseSnsTIDs(t *testing.T) {
	got, err := parseSnsTIDs(" 15000000000000000001, 7 ,")
	if err != nil || len(got) != 2 || uint64(got[0]) != 15000000000000000001 || got[1] != 7 {
		t.Fatalf("parseSnsTIDs = %v, %v", got, err)
	}
	if _, err := parseSnsTIDs("abc"); err == nil {
		t.Fatal("a non-numeric tid was accepted")
	}
}

func snsTestPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, w, h))); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const snsTestVideoSeed = 77

func snsTestMP4(size int) []byte {
	plain := make([]byte, size)
	for i := range plain {
		plain[i] = byte(i*7 + i>>9)
	}
	copy(plain, "\x00\x00\x00\x1cftypisom")
	return plain
}

type snsTestCDN struct {
	*httptest.Server
	hits    atomic.Int32
	ranges  atomic.Int32 // requests that asked for the rest of a file
	cutting atomic.Bool  // cut the next video off halfway
}

// snsTestServer is a Moments CDN: /pic is a picture XORed with seed, /cover
// the same picture XORed with the video seed, /video an MP4 whose first
// 128 KB are XORed with the video seed. It refuses a request without the
// post's token or without WeChat's user agent.
func snsTestServer(t *testing.T, picture []byte, seed uint64, video []byte) *snsTestCDN {
	t.Helper()
	xor := func(data []byte, seed uint64, n int) []byte {
		out := append([]byte(nil), data...)
		isaac64XOR(out[:min(n, len(out))], seed)
		return out
	}
	files := map[string][]byte{
		"/pic":   xor(picture, seed, len(picture)),
		"/cover": xor(picture, snsTestVideoSeed, len(picture)),
		"/video": xor(video, snsTestVideoSeed, snsVideoEncrypted),
	}
	cdn := &snsTestCDN{}
	cdn.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdn.hits.Add(1)
		data, ok := files[r.URL.Path]
		switch {
		case !ok:
			http.Error(w, "gone", http.StatusNotFound)
		case r.URL.Query().Get("token") != "tok" || r.URL.Query().Get("idx") != "1" || !strings.Contains(r.UserAgent(), "MicroMessenger"):
			http.Error(w, "sns illegal ua", http.StatusBadRequest)
		case r.URL.Path == "/video" && cdn.cutting.Swap(false):
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			_, _ = w.Write(data[:len(data)/2])
			panic(http.ErrAbortHandler)
		default:
			if r.Header.Get("Range") != "" {
				cdn.ranges.Add(1)
			}
			http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
		}
	}))
	t.Cleanup(cdn.Close)
	oldAllowed, oldClient := snsHostAllowed, snsHTTPClient
	snsHostAllowed = func(string) bool { return true }
	snsHTTPClient = cdn.Client()
	t.Cleanup(func() { snsHostAllowed, snsHTTPClient = oldAllowed, oldClient })
	return cdn
}

func snsTestPost(tid string, media ...snsMedia) *snsPost {
	return &snsPost{TID: tid, Media: media}
}

func snsTestImage(url string, w, h int) snsMedia {
	return snsMedia{Type: "image", Width: w, Height: h,
		snsMediaSource: &snsMediaSource{URL: url, URLToken: "tok", URLKey: "42", URLEncIdx: "1"}}
}

// A video carries its token in the address and its seed in <enc key>; the
// url and thumb keys are "0", as WeChat writes them.
func snsTestVideo(base string) snsMedia {
	return snsMedia{Type: "video", Width: 30, Height: 60, snsMediaSource: &snsMediaSource{
		URL: base + "/video?token=tok&idx=1", URLKey: "0", Thumb: base + "/cover?token=tok&idx=1", ThumbKey: "0", EncKey: "77"}}
}

func TestAttachSnsMediaDownloadsInOrderThenReadsLocally(t *testing.T) {
	t.Setenv("WECHAT_CLI_STATE_DIR", t.TempDir())
	t.Setenv("WECHAT_CLI_STRICT_READ_ONLY", "")
	plain, video := snsTestPNG(t, 30, 60), snsTestMP4(300_000)
	srv := snsTestServer(t, plain, 42, video)
	s := &server{}
	post := snsTestPost("15000000000000000001",
		snsTestImage(srv.URL+"/pic", 300, 600), // the CDN served a scaled copy of the same shape
		snsTestVideo(srv.URL),
		snsTestImage(srv.URL+"/pic", 300, 600),
	)

	s.attachSnsMedia([]*snsPost{post}, false)
	if post.Media[0].Path != "" || srv.hits.Load() != 0 || len(post.Warnings) != 0 {
		t.Fatalf("a read without media touched the network: %#v hits=%d", post, srv.hits.Load())
	}

	s.attachSnsMedia([]*snsPost{post}, true)
	dir, _ := s.snsMediaDir()
	for path, want := range map[string]struct {
		name string
		data []byte
	}{
		post.Media[0].Path:      {"1.png", plain},
		post.Media[1].Path:      {"2.mp4", video},
		post.Media[1].CoverPath: {"2.cover.png", plain},
		post.Media[2].Path:      {"3.png", plain},
	} {
		if path != filepath.Join(dir, post.TID, want.name) {
			t.Fatalf("path = %q, want …/%s/%s", path, post.TID, want.name)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want.data) {
			t.Fatalf("%s is not the decrypted file: %v", want.name, err)
		}
	}
	if len(post.Warnings) != 0 {
		t.Fatalf("warnings = %v", post.Warnings)
	}

	before := srv.hits.Load()
	again := snsTestPost(post.TID, snsTestImage(srv.URL+"/pic", 300, 600), snsTestVideo(srv.URL))
	s.attachSnsMedia([]*snsPost{again}, false)
	if again.Media[0].Path == "" || again.Media[1].Path == "" || again.Media[1].CoverPath == "" || srv.hits.Load() != before {
		t.Fatalf("downloaded media was not read locally: %#v", again.Media)
	}

	// The default view carries no CDN material.
	for i := range again.Media {
		again.Media[i].snsMediaSource = nil
	}
	out, _ := json.Marshal(again)
	if strings.Contains(string(out), "url") || strings.Contains(string(out), "token") || strings.Contains(string(out), "enc_key") {
		t.Fatalf("default view leaks source fields: %s", out)
	}
}

func TestSnsVideoResumesWhereItWasCutOff(t *testing.T) {
	t.Setenv("WECHAT_CLI_STATE_DIR", t.TempDir())
	t.Setenv("WECHAT_CLI_STRICT_READ_ONLY", "")
	video := snsTestMP4(400_000)
	srv := snsTestServer(t, snsTestPNG(t, 30, 60), 42, video)
	s := &server{}
	dir, _ := s.snsMediaDir()
	part := filepath.Join(dir, "8", "1.mp4.part")

	srv.cutting.Store(true)
	post := snsTestPost("8", snsTestVideo(srv.URL))
	s.attachSnsMedia([]*snsPost{post}, true)
	if post.Media[0].Path != "" || strings.Join(post.Warnings, ",") != "sns_media_pending" {
		t.Fatalf("a cut-off video: path=%q warnings=%v", post.Media[0].Path, post.Warnings)
	}
	half, err := os.ReadFile(part)
	if err != nil || len(half) != len(video)/2 || !bytes.Equal(half, video[:len(half)]) {
		t.Fatalf("the part file is not the decrypted first half: %d bytes, %v", len(half), err)
	}

	post = snsTestPost("8", snsTestVideo(srv.URL))
	s.attachSnsMedia([]*snsPost{post}, true)
	got, err := os.ReadFile(post.Media[0].Path)
	if err != nil || !bytes.Equal(got, video) || len(post.Warnings) != 0 {
		t.Fatalf("the resumed video is not the whole video: %v %v", err, post.Warnings)
	}
	if srv.ranges.Load() != 1 {
		t.Fatalf("the second read asked for a range %d times, want 1", srv.ranges.Load())
	}
	if _, err := os.Stat(part); !os.IsNotExist(err) {
		t.Fatalf("the part file was left behind: %v", err)
	}
}

func TestAttachSnsMediaExplainsMissingMedia(t *testing.T) {
	t.Setenv("WECHAT_CLI_STATE_DIR", t.TempDir())
	t.Setenv("WECHAT_CLI_STRICT_READ_ONLY", "")
	srv := snsTestServer(t, snsTestPNG(t, 30, 60), 42, snsTestMP4(1000))
	s := &server{}

	gone := snsTestPost("1", snsTestImage(srv.URL+"/gone", 30, 60))
	wrongShape := snsTestPost("2", snsTestImage(srv.URL+"/pic", 600, 300))
	wrongKey := snsTestPost("3", snsTestImage(srv.URL+"/pic", 30, 60))
	wrongKey.Media[0].URLKey = "43"
	notVideo := snsTestPost("4", snsTestVideo(srv.URL))
	notVideo.Media[0].EncKey = "78"
	badTID := snsTestPost("../3", snsTestImage(srv.URL+"/pic", 30, 60))
	s.attachSnsMedia([]*snsPost{gone, wrongShape, wrongKey, notVideo, badTID}, true)
	for _, p := range []*snsPost{gone, wrongShape, wrongKey, notVideo} {
		if p.Media[0].Path != "" || strings.Join(p.Warnings, ",") != "sns_media_unavailable" {
			t.Fatalf("post %s: path=%q warnings=%v", p.TID, p.Media[0].Path, p.Warnings)
		}
	}
	if badTID.Media[0].Path != "" {
		t.Fatalf("a tid that is not a number reached the cache: %q", badTID.Media[0].Path)
	}
	// A shared link's url is the link; its picture is the thumb, whatever size it declares.
	link := snsTestPost("6", snsMedia{Type: "image", Width: 3357004280, Height: 32623, snsMediaSource: &snsMediaSource{
		URL: "https://example.com/article", Thumb: srv.URL + "/pic", ThumbToken: "tok", ThumbKey: "42"}})
	oldAllowed := snsHostAllowed
	snsHostAllowed = func(host string) bool { return host != "example.com" }
	s.attachSnsMedia([]*snsPost{link}, true)
	snsHostAllowed = oldAllowed
	if link.Media[0].Path == "" || len(link.Warnings) != 0 {
		t.Fatalf("a shared link's thumbnail: path=%q warnings=%v", link.Media[0].Path, link.Warnings)
	}

	srv.Close()
	offline := snsTestPost("4", snsTestImage(srv.URL+"/pic", 30, 60))
	s.attachSnsMedia([]*snsPost{offline}, true)
	if strings.Join(offline.Warnings, ",") != "sns_media_pending" {
		t.Fatalf("an unreachable CDN must be retried, got %v", offline.Warnings)
	}

	before := srv.hits.Load()
	t.Setenv("WECHAT_CLI_STRICT_READ_ONLY", "1")
	strict := snsTestPost("5", snsTestImage(srv.URL+"/pic", 30, 60), snsTestVideo(srv.URL))
	s.attachSnsMedia([]*snsPost{strict}, true)
	if strings.Join(strict.Warnings, ",") != "sns_media_fetch_disabled" || srv.hits.Load() != before {
		t.Fatalf("strict read-only downloaded or stayed silent: %v", strict.Warnings)
	}
}

func TestSnsHostAllowedOnlyMomentsCDN(t *testing.T) {
	for host, want := range map[string]bool{
		"szmmsns.qpic.cn": true, "shmmsns.qpic.cn": true, "mmsns.qpic.cn": true, "mmsns.hk.wechat.com": true, "mmsns.c2c.wechat.com": true,
		"shzjwxsns.video.qq.com": true, "szzjwxsns.video.qq.com": true, "vweixinthumb.tc.qq.com": true, "snsvideo.c2c.wechat.com": true,
		"video.qq.com": false, "v.qq.com": false, "evil.tc.qq.com": false, "mmbiz.qpic.cn": false,
		"qpic.cn": false, "mmsns.qpic.cn.evil.com": false, "evil-mmsns.qpic.cn": false, "127.0.0.1": false, "localhost": false,
	} {
		if got := snsHostAllowed(host); got != want {
			t.Errorf("snsHostAllowed(%q) = %v, want %v", host, got, want)
		}
	}
}
