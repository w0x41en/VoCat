package server

import (
	"bytes"
	"compress/gzip"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

// staticGzipCache holds gzip-compressed copies of compressible embedded web
// assets. The bundle is immutable for the life of the binary, so each file is
// compressed once on first request.
type staticGzipCache struct {
	mu    sync.Mutex
	files map[string][]byte
}

var compressibleStaticExtensions = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".svg": true, ".json": true,
	".html": true, ".txt": true, ".map": true, ".webmanifest": true,
}

func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		coding, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(coding), "gzip") {
			continue
		}
		params = strings.ReplaceAll(params, " ", "")
		return params != "q=0" && params != "q=0.0" && params != "q=0.00" && params != "q=0.000"
	}
	return false
}

func (cache *staticGzipCache) get(assets fs.FS, name string) ([]byte, bool) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if compressed, ok := cache.files[name]; ok {
		return compressed, compressed != nil
	}
	if cache.files == nil {
		cache.files = make(map[string][]byte)
	}
	raw, err := fs.ReadFile(assets, name)
	if err != nil || len(raw) < 1024 {
		cache.files[name] = nil
		return nil, false
	}
	var buffer bytes.Buffer
	writer, _ := gzip.NewWriterLevel(&buffer, gzip.BestCompression)
	if _, err := writer.Write(raw); err != nil || writer.Close() != nil || buffer.Len() >= len(raw) {
		cache.files[name] = nil
		return nil, false
	}
	compressed := buffer.Bytes()
	cache.files[name] = compressed
	return compressed, true
}

// serveStaticAsset serves one embedded web file. On a slow link (the OpenStick
// on 2.4 GHz Wi-Fi uploads at ~10 KB/s) an 800 KB bundle cannot finish inside
// the server's 40 s WriteTimeout, so the browser receives a truncated script
// and the page stays blank. Static files therefore clear the write deadline
// and are sent gzip-compressed when the client allows it.
func (s *Server) serveStaticAsset(w http.ResponseWriter, r *http.Request, name string) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	extension := strings.ToLower(path.Ext(name))
	if !compressibleStaticExtensions[extension] {
		s.fileServer.ServeHTTP(w, r)
		return
	}
	w.Header().Add("Vary", "Accept-Encoding")
	if !acceptsGzip(r) {
		s.fileServer.ServeHTTP(w, r)
		return
	}
	compressed, ok := s.staticGzip.get(s.assets, name)
	if !ok {
		s.fileServer.ServeHTTP(w, r)
		return
	}
	if contentType := mime.TypeByExtension(extension); contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	w.Header().Set("Content-Encoding", "gzip")
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(compressed))
}
