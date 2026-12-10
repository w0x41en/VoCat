package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"vocat/internal/store"
)

func TestDeleteCallRecordingsClearsOnlyFinishedRecordings(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "wwan0")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a-mix.wav", "a-stems.wav", "b.WAV", "c-mix.wav.tmp", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{recordingDir: root}
	recorder := httptest.NewRecorder()
	s.handleCallRecordings(recorder, httptest.NewRequest(http.MethodDelete, "/calls/recordings", nil), store.Device{ID: "wwan0"}, "")
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, entry := range entries {
		left = append(left, entry.Name())
	}
	if len(left) != 2 || left[0] != "c-mix.wav.tmp" || left[1] != "notes.txt" {
		t.Fatalf("remaining files = %v", left)
	}
}

func TestDeleteCallRecordingRemovesOneFile(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "wwan0")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a-mix.wav", "b-mix.wav"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{recordingDir: root}
	device := store.Device{ID: "wwan0"}
	recorder := httptest.NewRecorder()
	s.handleCallRecordings(recorder, httptest.NewRequest(http.MethodDelete, "/calls/recordings/a-mix.wav", nil), device, "a-mix.wav")
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "a-mix.wav")); !os.IsNotExist(err) {
		t.Fatalf("a-mix.wav still present: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "b-mix.wav")); err != nil {
		t.Fatalf("b-mix.wav removed: %v", err)
	}
	for name, want := range map[string]int{"a-mix.wav": http.StatusNotFound, "../x.wav": http.StatusBadRequest, "b-mix.txt": http.StatusBadRequest} {
		recorder = httptest.NewRecorder()
		s.handleCallRecordings(recorder, httptest.NewRequest(http.MethodDelete, "/calls/recordings/x", nil), device, name)
		if recorder.Code != want {
			t.Fatalf("delete %q status = %d, want %d", name, recorder.Code, want)
		}
	}
}
