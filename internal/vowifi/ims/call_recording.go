package ims

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
)

// callRecorder keeps the two directions separate while a call is in progress
// and publishes both a split stereo WAV and a centered mixed stereo WAV when
// the RTP media is closed. The split file is useful for extracting either
// participant; the mixed file plays the complete conversation in both ears in
// ordinary stereo players.
type callRecorder struct {
	mu       sync.Mutex
	dir      string
	filename string // mixed playback file, retained as RecordingFile
	stems    string // left=remote, right=local
	remote   []int16
	local    []int16
	closed   bool
	ready    bool
}

func newCallRecorder(dir, callID, number string, startedAt time.Time) (*callRecorder, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, nil
	}
	if !filepath.IsAbs(dir) {
		return nil, errors.New("ims: recording directory must be absolute")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("ims: create recording directory: %w", err)
	}
	stamp := startedAt.UTC().Format("20060102-150405")
	base := fmt.Sprintf("%s-%s-%s", stamp, safeRecordingPart(number, 32), safeRecordingPart(callID, 48))
	return &callRecorder{
		dir:      dir,
		filename: base + "-mix.wav",
		stems:    base + "-stems.wav",
	}, nil
}

func safeRecordingPart(value string, max int) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "unknown"
	}
	var builder strings.Builder
	for _, character := range value {
		if builder.Len() >= max {
			break
		}
		if unicode.IsLetter(character) || unicode.IsDigit(character) || character == '-' || character == '_' || character == '.' {
			builder.WriteRune(character)
		} else {
			builder.WriteByte('_')
		}
	}
	if builder.Len() == 0 {
		return "unknown"
	}
	return builder.String()
}

func (recorder *callRecorder) Name() string {
	if recorder == nil {
		return ""
	}
	return recorder.filename
}

func (recorder *callRecorder) StemsName() string {
	if recorder == nil {
		return ""
	}
	return recorder.stems
}

func (recorder *callRecorder) WriteRemote(samples []int16) {
	if recorder == nil || len(samples) == 0 {
		return
	}
	recorder.mu.Lock()
	if !recorder.closed {
		recorder.remote = append(recorder.remote, samples...)
	}
	recorder.mu.Unlock()
}

func (recorder *callRecorder) WriteLocal(samples []int16) {
	if recorder == nil || len(samples) == 0 {
		return
	}
	recorder.mu.Lock()
	if !recorder.closed {
		recorder.local = append(recorder.local, samples...)
	}
	recorder.mu.Unlock()
}

func (recorder *callRecorder) Ready() bool {
	if recorder == nil {
		return false
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	return recorder.ready
}

func (recorder *callRecorder) Close() error {
	if recorder == nil {
		return nil
	}
	recorder.mu.Lock()
	if recorder.closed {
		ready := recorder.ready
		recorder.mu.Unlock()
		if ready {
			return nil
		}
		return nil
	}
	recorder.closed = true
	remote, local := recorder.remote, recorder.local
	recorder.mu.Unlock()

	mixPath := filepath.Join(recorder.dir, recorder.filename)
	stemsPath := filepath.Join(recorder.dir, recorder.stems)
	if err := writeAtomicWAV(stemsPath, remote, local, false); err != nil {
		return fmt.Errorf("ims: write split call recording: %w", err)
	}
	if err := writeAtomicWAV(mixPath, remote, local, true); err != nil {
		_ = os.Remove(stemsPath)
		return fmt.Errorf("ims: write mixed call recording: %w", err)
	}
	recorder.mu.Lock()
	recorder.ready = true
	recorder.mu.Unlock()
	return nil
}

func writeAtomicWAV(path string, remote, local []int16, mixed bool) error {
	tempPath := path + ".tmp"
	file, err := os.OpenFile(tempPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create WAV: %w", err)
	}
	if err := writeStereoWAV(file, remote, local, mixed); err != nil {
		_ = file.Close()
		_ = os.Remove(tempPath)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("close WAV: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("publish WAV: %w", err)
	}
	return nil
}

func writeStereoWAV(file *os.File, remote, local []int16, mixed bool) error {
	if file == nil {
		return errors.New("ims: call recording file is unavailable")
	}
	frames := len(remote)
	if len(local) > frames {
		frames = len(local)
	}
	dataBytes := frames * 4
	header := make([]byte, 44)
	copy(header[0:4], "RIFF")
	binary.LittleEndian.PutUint32(header[4:8], uint32(36+dataBytes))
	copy(header[8:12], "WAVE")
	copy(header[12:16], "fmt ")
	binary.LittleEndian.PutUint32(header[16:20], 16)
	binary.LittleEndian.PutUint16(header[20:22], 1)
	binary.LittleEndian.PutUint16(header[22:24], 2)
	binary.LittleEndian.PutUint32(header[24:28], 8000)
	binary.LittleEndian.PutUint32(header[28:32], 8000*4)
	binary.LittleEndian.PutUint16(header[32:34], 4)
	binary.LittleEndian.PutUint16(header[34:36], 16)
	copy(header[36:40], "data")
	binary.LittleEndian.PutUint32(header[40:44], uint32(dataBytes))
	if _, err := file.Write(header); err != nil {
		return fmt.Errorf("ims: write call recording header: %w", err)
	}
	buffer := make([]byte, 4096*4)
	for offset := 0; offset < frames; {
		count := len(buffer) / 4
		if remaining := frames - offset; remaining < count {
			count = remaining
		}
		for index := 0; index < count; index++ {
			frame := offset + index
			left, right := sampleAt(remote, frame), sampleAt(local, frame)
			if mixed {
				value := mixSamples(left, right)
				left, right = value, value
			}
			binary.LittleEndian.PutUint16(buffer[index*4:], uint16(left))
			binary.LittleEndian.PutUint16(buffer[index*4+2:], uint16(right))
		}
		if _, err := file.Write(buffer[:count*4]); err != nil {
			return fmt.Errorf("ims: write call recording audio: %w", err)
		}
		offset += count
	}
	return nil
}

func sampleAt(samples []int16, index int) int16 {
	if index < 0 || index >= len(samples) {
		return 0
	}
	return samples[index]
}

// mixSamples combines the two signed PCM directions without allowing normal
// speech peaks to overflow. Averaging keeps the result inside int16 even when
// both participants speak at full scale; absent directions retain their
// silence naturally.
func mixSamples(remote, local int16) int16 {
	return int16((int32(remote) + int32(local)) / 2)
}
