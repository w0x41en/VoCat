package server

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func newStaticTestServer() (*Server, string) {
	script := strings.Repeat("console.log('vocat');\n", 400)
	assets := fstest.MapFS{
		"index.html":         {Data: []byte("<!doctype html><div id=root></div>")},
		"assets/app-1234.js": {Data: []byte(script)},
		"assets/logo.png":    {Data: bytes.Repeat([]byte{0x89}, 4096)},
	}
	return &Server{assets: assets, indexHTML: assets["index.html"].Data, fileServer: http.FileServer(http.FS(assets))}, script
}

func TestStaticAssetServedGzipWhenAccepted(t *testing.T) {
	server, script := newStaticTestServer()
	request := httptest.NewRequest(http.MethodGet, "/assets/app-1234.js", nil)
	request.Header.Set("Accept-Encoding", "gzip, deflate, br")
	recorder := httptest.NewRecorder()
	server.handleSPA(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d", recorder.Code)
	}
	if got := recorder.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", got)
	}
	if got := recorder.Header().Get("Vary"); got != "Accept-Encoding" {
		t.Fatalf("Vary = %q", got)
	}
	if !strings.HasPrefix(recorder.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("Content-Type = %q", recorder.Header().Get("Content-Type"))
	}
	if recorder.Body.Len() >= len(script) {
		t.Fatalf("compressed body %d bytes is not smaller than %d", recorder.Body.Len(), len(script))
	}
	reader, err := gzip.NewReader(recorder.Body)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(reader)
	if err != nil || string(plain) != script {
		t.Fatalf("decompressed body mismatch (err %v)", err)
	}
}

func TestStaticAssetPlainWithoutGzip(t *testing.T) {
	server, script := newStaticTestServer()
	for _, encoding := range []string{"", "identity", "gzip;q=0"} {
		request := httptest.NewRequest(http.MethodGet, "/assets/app-1234.js", nil)
		if encoding != "" {
			request.Header.Set("Accept-Encoding", encoding)
		}
		recorder := httptest.NewRecorder()
		server.handleSPA(recorder, request)
		if recorder.Header().Get("Content-Encoding") != "" || recorder.Body.String() != script {
			t.Fatalf("Accept-Encoding %q: got encoding %q, %d bytes", encoding,
				recorder.Header().Get("Content-Encoding"), recorder.Body.Len())
		}
	}
}

func TestStaticBinaryAssetNotRecompressed(t *testing.T) {
	server, _ := newStaticTestServer()
	request := httptest.NewRequest(http.MethodGet, "/assets/logo.png", nil)
	request.Header.Set("Accept-Encoding", "gzip")
	recorder := httptest.NewRecorder()
	server.handleSPA(recorder, request)
	if recorder.Header().Get("Content-Encoding") != "" || recorder.Body.Len() != 4096 {
		t.Fatalf("png: encoding %q, %d bytes", recorder.Header().Get("Content-Encoding"), recorder.Body.Len())
	}
}
