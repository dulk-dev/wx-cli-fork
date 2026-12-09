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
	"strings"
	"sync/atomic"
	"testing"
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

// snsTestServer serves one encrypted picture at /pic, counting requests, and
// refuses any request without the post's token.
func snsTestServer(t *testing.T, plain []byte, seed uint64) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	enc := append([]byte(nil), plain...)
	isaac64XOR(enc, seed)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch {
		case r.URL.Path == "/gone":
			http.Error(w, "gone", http.StatusNotFound)
		case r.URL.Query().Get("token") != "tok" || r.URL.Query().Get("idx") != "1":
			http.Error(w, "no token", http.StatusForbidden)
		default:
			_, _ = w.Write(enc)
		}
	}))
	t.Cleanup(srv.Close)
	oldAllowed, oldClient := snsHostAllowed, snsHTTPClient
	snsHostAllowed = func(string) bool { return true }
	snsHTTPClient = srv.Client()
	t.Cleanup(func() { snsHostAllowed, snsHTTPClient = oldAllowed, oldClient })
	return srv, &hits
}

func snsTestPost(tid string, media ...snsMedia) *snsPost {
	return &snsPost{TID: tid, Media: media}
}

func snsTestImage(url string, w, h int) snsMedia {
	return snsMedia{Type: "image", Width: w, Height: h,
		snsMediaSource: &snsMediaSource{URL: url, URLToken: "tok", URLKey: "42", URLEncIdx: "1"}}
}

func TestAttachSnsMediaDownloadsInOrderThenReadsLocally(t *testing.T) {
	t.Setenv("WECHAT_CLI_STATE_DIR", t.TempDir())
	t.Setenv("WECHAT_CLI_STRICT_READ_ONLY", "")
	plain := snsTestPNG(t, 30, 60)
	srv, hits := snsTestServer(t, plain, 42)
	s := &server{}
	post := snsTestPost("15000000000000000001",
		snsTestImage(srv.URL+"/pic", 300, 600), // the CDN served a scaled copy of the same shape
		snsMedia{Type: "video", snsMediaSource: &snsMediaSource{URL: srv.URL + "/video"}},
		snsTestImage(srv.URL+"/pic", 300, 600),
	)

	s.attachSnsMedia([]*snsPost{post}, false)
	if post.Media[0].Path != "" || hits.Load() != 0 || len(post.Warnings) != 0 {
		t.Fatalf("a read without media touched the network: %#v hits=%d", post, hits.Load())
	}

	s.attachSnsMedia([]*snsPost{post}, true)
	dir, _ := s.snsMediaDir()
	for i, want := range map[int]string{0: "1.png", 2: "3.png"} {
		path := post.Media[i].Path
		if path != filepath.Join(dir, post.TID, want) {
			t.Fatalf("media[%d].path = %q, want …/%s/%s", i, path, post.TID, want)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("media[%d] is not the decrypted picture: %v", i, err)
		}
	}
	if post.Media[1].Path != "" || strings.Join(post.Warnings, ",") != "sns_video_not_supported" {
		t.Fatalf("video handling: path=%q warnings=%v", post.Media[1].Path, post.Warnings)
	}

	before := hits.Load()
	again := snsTestPost(post.TID, snsTestImage(srv.URL+"/pic", 300, 600))
	s.attachSnsMedia([]*snsPost{again}, false)
	if again.Media[0].Path == "" || hits.Load() != before {
		t.Fatalf("a downloaded picture was not read locally: path=%q", again.Media[0].Path)
	}

	// The default view carries no CDN material.
	again.Media[0].snsMediaSource = nil
	out, _ := json.Marshal(again)
	if strings.Contains(string(out), "url") || strings.Contains(string(out), "token") {
		t.Fatalf("default view leaks source fields: %s", out)
	}
}

func TestAttachSnsMediaExplainsMissingPictures(t *testing.T) {
	t.Setenv("WECHAT_CLI_STATE_DIR", t.TempDir())
	t.Setenv("WECHAT_CLI_STRICT_READ_ONLY", "")
	srv, hits := snsTestServer(t, snsTestPNG(t, 30, 60), 42)
	s := &server{}

	gone := snsTestPost("1", snsTestImage(srv.URL+"/gone", 30, 60))
	wrongShape := snsTestPost("2", snsTestImage(srv.URL+"/pic", 600, 300))
	wrongKey := snsTestPost("3", snsTestImage(srv.URL+"/pic", 30, 60))
	wrongKey.Media[0].URLKey = "43"
	badTID := snsTestPost("../3", snsTestImage(srv.URL+"/pic", 30, 60))
	s.attachSnsMedia([]*snsPost{gone, wrongShape, wrongKey, badTID}, true)
	for _, p := range []*snsPost{gone, wrongShape, wrongKey} {
		if p.Media[0].Path != "" || strings.Join(p.Warnings, ",") != "sns_media_unavailable" {
			t.Fatalf("post %s: path=%q warnings=%v", p.TID, p.Media[0].Path, p.Warnings)
		}
	}
	if badTID.Media[0].Path != "" {
		t.Fatalf("a tid that is not a number reached the cache: %q", badTID.Media[0].Path)
	}

	srv.Close()
	offline := snsTestPost("4", snsTestImage(srv.URL+"/pic", 30, 60))
	s.attachSnsMedia([]*snsPost{offline}, true)
	if strings.Join(offline.Warnings, ",") != "sns_media_pending" {
		t.Fatalf("an unreachable CDN must be retried, got %v", offline.Warnings)
	}

	before := hits.Load()
	t.Setenv("WECHAT_CLI_STRICT_READ_ONLY", "1")
	strict := snsTestPost("5", snsTestImage(srv.URL+"/pic", 30, 60))
	s.attachSnsMedia([]*snsPost{strict}, true)
	if strings.Join(strict.Warnings, ",") != "sns_media_fetch_disabled" || hits.Load() != before {
		t.Fatalf("strict read-only downloaded or stayed silent: %v", strict.Warnings)
	}
}

func TestSnsHostAllowedOnlyMomentsCDN(t *testing.T) {
	for host, want := range map[string]bool{
		"szmmsns.qpic.cn": true, "shmmsns.qpic.cn": true, "mmsns.qpic.cn": true, "mmsns.hk.wechat.com": true,
		"qpic.cn": false, "mmsns.qpic.cn.evil.com": false, "evil-mmsns.qpic.cn": false, "127.0.0.1": false, "localhost": false,
	} {
		if got := snsHostAllowed(host); got != want {
			t.Errorf("snsHostAllowed(%q) = %v, want %v", host, got, want)
		}
	}
}
