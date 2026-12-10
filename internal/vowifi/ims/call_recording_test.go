package ims

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vocat/internal/vowifi"
)

func TestCallRecorderWritesSplitAndMixedWAV(t *testing.T) {
	dir := t.TempDir()
	recorder, err := newCallRecorder(dir, "call@example.test", "+44123", time.Date(2026, 8, 28, 12, 34, 56, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	recorder.WriteRemote([]int16{100, 200, 300})
	recorder.WriteLocal([]int16{-100, -200})
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	if !recorder.Ready() {
		t.Fatal("recording was not marked ready")
	}
	data, err := os.ReadFile(filepath.Join(dir, recorder.StemsName()))
	if err != nil {
		t.Fatal(err)
	}
	if string(data[:4]) != "RIFF" || string(data[8:12]) != "WAVE" {
		t.Fatalf("unexpected WAV header: %q", data[:12])
	}
	if got := binary.LittleEndian.Uint32(data[40:44]); got != 12 {
		t.Fatalf("data size = %d, want 12", got)
	}
	want := []int16{100, -100, 200, -200, 300, 0}
	for index, sample := range want {
		got := int16(binary.LittleEndian.Uint16(data[44+index*2:]))
		if got != sample {
			t.Fatalf("sample %d = %d, want %d", index, got, sample)
		}
	}
	mix, err := os.ReadFile(filepath.Join(dir, recorder.Name()))
	if err != nil {
		t.Fatal(err)
	}
	wantMix := []int16{0, 0, 0, 0, 150, 150}
	for index, sample := range wantMix {
		got := int16(binary.LittleEndian.Uint16(mix[44+index*2:]))
		if got != sample {
			t.Fatalf("mixed sample %d = %d, want %d", index, got, sample)
		}
	}
	if len(mix) != len(data) {
		t.Fatalf("mixed and split WAV sizes differ: mix=%d split=%d", len(mix), len(data))
	}
}

func TestFinishedRecordedCallPublishesBothWAVFiles(t *testing.T) {
	dir := t.TempDir()
	session := &Session{
		provider: &Provider{config: Config{RecordCalls: true, RecordingDir: dir}},
		calls:    make(map[string]*imsCall),
	}
	media, err := newRTPMedia(net.ParseIP("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	call := session.recordedCall(vowifi.Call{ID: "call-1", Number: "+447700900123", StartedAt: time.Now()}, media)
	if !call.Recording || call.RecordingFile == "" || call.RecordingStemsFile == "" {
		t.Fatalf("call = %#v", call)
	}
	media.currentRecorder().WriteRemote([]int16{100, 200})
	media.currentRecorder().WriteLocal([]int16{-100})
	session.calls["call-1"] = &imsCall{public: call, media: media}
	session.finishCall("call-1", "ended", 0, "")
	if !session.calls["call-1"].public.RecordingReady {
		t.Fatal("recording was not marked ready")
	}
	for _, name := range []string{call.RecordingFile, call.RecordingStemsFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Size() != 44+2*4 {
			t.Fatalf("%s: %v size %v", name, err, info)
		}
	}
}
