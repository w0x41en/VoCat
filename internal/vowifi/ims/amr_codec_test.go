package ims

import (
	"math"
	"testing"
)

// BenchmarkAMRCodecFrame measures one 20 ms frame of encode plus decode; on the
// OpenStick it must stay far below the 20 ms real-time budget.
func BenchmarkAMRCodecFrame(b *testing.B) {
	codec, err := newAMRCodec(amrParameters{})
	if err != nil {
		b.Fatal(err)
	}
	samples := make([]int16, rtpPacketSamples)
	for index := range samples {
		samples[index] = int16(6000 * math.Sin(float64(index)*2*math.Pi*440/8000))
	}
	b.ResetTimer()
	for range b.N {
		encoded, err := codec.encode(samples)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := codec.decode(encoded); err != nil {
			b.Fatal(err)
		}
	}
}
