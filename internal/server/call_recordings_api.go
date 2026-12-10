package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"vocat/internal/store"
)

const callSettingsKey = "calls.preferences"

type callSettings struct {
	AutoAnswer       bool `json:"auto_answer"`
	RecordingEnabled bool `json:"recording_enabled"`
}

func (s *Server) handleCallSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		settings := callSettings{}
		if value, err := s.store.AppSetting(r.Context(), callSettingsKey); err == nil {
			_ = json.Unmarshal(value.Value, &settings)
		} else if !errors.Is(err, store.ErrNotFound) {
			s.writeStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": settings})
	case http.MethodPut:
		var request struct {
			AutoAnswer       *bool `json:"auto_answer"`
			RecordingEnabled *bool `json:"recording_enabled"`
		}
		if err := s.decodeJSON(w, r, &request); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		settings := callSettings{}
		if value, err := s.store.AppSetting(r.Context(), callSettingsKey); err == nil {
			_ = json.Unmarshal(value.Value, &settings)
		} else if !errors.Is(err, store.ErrNotFound) {
			s.writeStoreError(w, err)
			return
		}
		if request.AutoAnswer != nil {
			settings.AutoAnswer = *request.AutoAnswer
		}
		if request.RecordingEnabled != nil {
			settings.RecordingEnabled = *request.RecordingEnabled
		}
		raw, err := json.Marshal(settings)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "an internal error occurred")
			return
		}
		if err := s.store.UpsertAppSetting(r.Context(), store.AppSetting{Key: callSettingsKey, Value: raw}); err != nil {
			s.writeStoreError(w, err)
			return
		}
		reconnectRequested := 0
		if s.vowifi != nil {
			if devices, listErr := s.store.ListDevices(r.Context()); listErr == nil {
				for _, device := range devices {
					if !device.VoWiFiEnabled {
						continue
					}
					if _, reconnectErr := s.vowifi.RequestReconnect(device.ID); reconnectErr == nil {
						reconnectRequested++
					}
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
			"auto_answer": settings.AutoAnswer, "recording_enabled": settings.RecordingEnabled,
			"reconnect_requested": reconnectRequested,
		}})
	default:
		w.Header().Set("Allow", "GET, PUT")
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	}
}

func (s *Server) handleCallRecordings(w http.ResponseWriter, r *http.Request, config store.Device, filename string) bool {
	if r.Method == http.MethodDelete {
		s.deleteCallRecordings(w, config, filename)
		return true
	}
	if !requireMethod(w, r, http.MethodGet) {
		return true
	}
	if strings.TrimSpace(s.recordingDir) == "" {
		if filename == "" {
			writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"recordings": []any{}}})
		} else {
			writeError(w, http.StatusNotFound, "recording_not_found", "recording was not found")
		}
		return true
	}
	dir := filepath.Join(s.recordingDir, config.ID)
	if filename == "" {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"recordings": []any{}}})
				return true
			}
			writeError(w, http.StatusInternalServerError, "recordings_unavailable", "call recordings are unavailable")
			return true
		}
		type item struct {
			File       string    `json:"file"`
			Kind       string    `json:"kind"`
			Size       int64     `json:"size"`
			ModifiedAt time.Time `json:"modified_at"`
			URL        string    `json:"url"`
		}
		items := make([]item, 0, len(entries))
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.EqualFold(filepath.Ext(name), ".wav") || filepath.Base(name) != name {
				continue
			}
			info, statErr := entry.Info()
			if statErr != nil || !info.Mode().IsRegular() {
				continue
			}
			items = append(items, item{File: name, Kind: callRecordingKind(name), Size: info.Size(), ModifiedAt: info.ModTime().UTC(), URL: "/api/devices/" + config.ID + "/calls/recordings/" + name})
		}
		sort.Slice(items, func(i, j int) bool { return items[i].ModifiedAt.After(items[j].ModifiedAt) })
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"recordings": items}})
		return true
	}
	if !validCallRecordingName(filename) {
		writeError(w, http.StatusBadRequest, "invalid_recording", "recording file name is invalid")
		return true
	}
	path := filepath.Join(dir, filename)
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		writeError(w, http.StatusNotFound, "recording_not_found", "recording was not found")
		return true
	}
	w.Header().Set("Content-Type", "audio/wav")
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	} else {
		w.Header().Set("Content-Disposition", `inline; filename="`+filename+`"`)
	}
	http.ServeFile(w, r, path)
	return true
}

// deleteCallRecordings removes one recording, or every recording of the device
// when filename is empty. Recorders buffer in memory and only publish a .wav by
// renaming a finished .tmp file, so a call still in progress is never touched.
func (s *Server) deleteCallRecordings(w http.ResponseWriter, config store.Device, filename string) {
	if filename != "" && !validCallRecordingName(filename) {
		writeError(w, http.StatusBadRequest, "invalid_recording", "recording file name is invalid")
		return
	}
	if strings.TrimSpace(s.recordingDir) == "" {
		if filename != "" {
			writeError(w, http.StatusNotFound, "recording_not_found", "recording was not found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"deleted": 0}})
		return
	}
	dir := filepath.Join(s.recordingDir, config.ID)
	if filename != "" {
		path := filepath.Join(dir, filename)
		if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
			writeError(w, http.StatusNotFound, "recording_not_found", "recording was not found")
			return
		}
		if err := os.Remove(path); err != nil {
			writeError(w, http.StatusInternalServerError, "recording_delete_failed", "recording could not be deleted")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"deleted": 1}})
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"deleted": 0}})
			return
		}
		writeError(w, http.StatusInternalServerError, "recordings_unavailable", "call recordings are unavailable")
		return
	}
	deleted := 0
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || !validCallRecordingName(name) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusInternalServerError, "recording_delete_failed", "some recordings could not be deleted")
			return
		}
		deleted++
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"deleted": deleted}})
}

func validCallRecordingName(name string) bool {
	return filepath.Base(name) == name && !strings.ContainsAny(name, `/\\`) && strings.EqualFold(filepath.Ext(name), ".wav")
}

func callRecordingKind(name string) string {
	base := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".wav")
	switch {
	case strings.HasSuffix(base, "-mix"):
		return "mix"
	case strings.HasSuffix(base, "-stems"):
		return "stems"
	default:
		// Files created by older versions used the base name for the mixed
		// playback recording. Keep them playable and identify them as legacy.
		return "legacy"
	}
}
