package ims

import (
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	amrnb "github.com/VoiceBlender/goamr-nb"
	amrwb "github.com/VoiceBlender/goamr-wb"
)

// AMR-NB payload types this UE offers. IR.92 makes AMR-NB mandatory for every
// MMTEL UE, and some IMS networks refuse G.711 from the access side: Lebara
// answered a G.711-only INVITE with a bare 488.
//
// AMR-WB is never offered. goamr-wb's encoder diverges from the reference and
// clips loud speech (see its Encode documentation), so VoCat only accepts
// AMR-WB when a peer's offer leaves no other usable codec.
const (
	amrBandwidthEfficientPayload = 97
	amrOctetAlignedPayload       = 98
	amrOfferFmtp                 = "mode-change-capability=2;max-red=0"
)

// amrParameters is the RFC 4867 section 8.1 fmtp state VoCat can honour.
type amrParameters struct {
	wideband     bool
	octetAligned bool
	modeSet      []int
}

func (parameters amrParameters) name() string {
	if parameters.wideband {
		return "AMR-WB"
	}
	return "AMR"
}

func (parameters amrParameters) clockRate() int {
	if parameters.wideband {
		return amrwb.SampleRate
	}
	return amrnb.SampleRate
}

// highestMode is the top speech mode: 12.2 kbit/s (7) for AMR-NB and
// 23.85 kbit/s (8) for AMR-WB.
func (parameters amrParameters) highestMode() int {
	if parameters.wideband {
		return int(amrwb.Mode2385)
	}
	return int(amrnb.Mode1220)
}

// parseAMRParameters reads an AMR or AMR-WB fmtp line. It refuses the payload
// options the codecs cannot produce or consume: CRCs, robust sorting and
// interleaving.
func parseAMRParameters(fmtp string, wideband bool) (amrParameters, bool) {
	parameters := amrParameters{wideband: wideband}
	for _, item := range strings.Split(fmtp, ";") {
		name, value, _ := strings.Cut(strings.TrimSpace(item), "=")
		name, value = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
		switch name {
		case "octet-align":
			parameters.octetAligned = value == "1"
		case "crc", "robust-sorting":
			if value == "1" {
				return amrParameters{}, false
			}
		case "interleaving":
			return amrParameters{}, false
		case "mode-set":
			seen := make(map[int]bool)
			for _, field := range strings.Split(value, ",") {
				mode, err := strconv.Atoi(strings.TrimSpace(field))
				if err == nil && mode >= 0 && mode <= parameters.highestMode() && !seen[mode] {
					seen[mode] = true
					parameters.modeSet = append(parameters.modeSet, mode)
				}
			}
			if len(parameters.modeSet) == 0 {
				return amrParameters{}, false
			}
			sort.Ints(parameters.modeSet)
		}
	}
	return parameters, true
}

func (parameters amrParameters) allows(mode int) bool {
	if mode < 0 || mode > parameters.highestMode() {
		return false
	}
	if len(parameters.modeSet) == 0 {
		return true
	}
	for _, allowed := range parameters.modeSet {
		if allowed == mode {
			return true
		}
	}
	return false
}

// initialMode starts at the highest rate the peer allows; the peer can lower
// it at any time with a codec mode request.
func (parameters amrParameters) initialMode() int {
	if len(parameters.modeSet) == 0 {
		return parameters.highestMode()
	}
	return parameters.modeSet[len(parameters.modeSet)-1]
}

// answerFmtp echoes the negotiated framing and mode set back to the offerer.
func (parameters amrParameters) answerFmtp() string {
	var items []string
	if parameters.octetAligned {
		items = append(items, "octet-align=1")
	}
	if len(parameters.modeSet) > 0 {
		modes := make([]string, len(parameters.modeSet))
		for index, mode := range parameters.modeSet {
			modes[index] = strconv.Itoa(mode)
		}
		items = append(items, "mode-set="+strings.Join(modes, ","))
	}
	return strings.Join(items, ";")
}

// amrCodec carries one negotiated AMR-NB or AMR-WB stream behind VoCat's
// 8 kHz PCM interface. The encoder is used only under rtpMedia.writeMu and
// the decoder only by the receive goroutine, which hands a peer's mode
// request to the encoder through requestedMode.
type amrCodec struct {
	parameters    amrParameters
	requestedMode atomic.Int32

	nbEncoder *amrnb.Encoder
	nbDecoder *amrnb.Decoder

	wbEncoder  *amrwb.Encoder
	wbDecoder  *amrwb.Decoder
	upsample   halfBandResampler
	downsample halfBandResampler
	limiter    float64
}

func newAMRCodec(parameters amrParameters) (*amrCodec, error) {
	codec := &amrCodec{parameters: parameters, limiter: 1}
	codec.requestedMode.Store(int32(parameters.initialMode()))
	if parameters.wideband {
		encoder, err := amrwb.NewEncoder(amrwb.EncoderConfig{Mode: amrwb.Mode(parameters.initialMode()), OctetAligned: parameters.octetAligned})
		if err != nil {
			return nil, err
		}
		codec.wbEncoder = encoder
		codec.wbDecoder = amrwb.NewDecoder(amrwb.DecoderConfig{OctetAligned: parameters.octetAligned})
		return codec, nil
	}
	encoder, err := amrnb.NewEncoder(amrnb.EncoderConfig{Mode: amrnb.Mode(parameters.initialMode()), OctetAligned: parameters.octetAligned})
	if err != nil {
		return nil, err
	}
	codec.nbEncoder = encoder
	codec.nbDecoder = amrnb.NewDecoder(amrnb.DecoderConfig{OctetAligned: parameters.octetAligned})
	return codec, nil
}

// frameTicks is how far one 20 ms frame advances the RTP timestamp.
func (codec *amrCodec) frameTicks() uint32 {
	return uint32(codec.parameters.clockRate() / 50)
}

// encode turns one 20 ms frame of 8 kHz PCM into an RTP payload.
func (codec *amrCodec) encode(samples []int16) ([]byte, error) {
	if len(samples) != rtpPacketSamples {
		return nil, errors.New("ims: AMR frame must hold 160 samples")
	}
	mode := int(codec.requestedMode.Load())
	if !codec.parameters.wideband {
		codec.nbEncoder.SetMode(amrnb.Mode(mode))
		return codec.nbEncoder.Encode(samples)
	}
	wide := codec.upsample.up(samples)
	codec.limit(wide)
	codec.wbEncoder.SetMode(amrwb.Mode(mode))
	return codec.wbEncoder.Encode(wide)
}

// decode returns the 8 kHz PCM in one RTP payload and honours the codec mode
// request in its first four bits, which both RFC 4867 framings place there.
func (codec *amrCodec) decode(payload []byte) ([]int16, error) {
	if len(payload) == 0 {
		return nil, errors.New("ims: empty AMR payload")
	}
	if request := int(payload[0] >> 4); codec.parameters.allows(request) {
		codec.requestedMode.Store(int32(request))
	}
	if !codec.parameters.wideband {
		return codec.nbDecoder.Decode(payload)
	}
	wide, err := codec.wbDecoder.Decode(payload)
	if err != nil {
		return nil, err
	}
	return codec.downsample.down(wide), nil
}

// amrWidebandPeak keeps the encoder input at or below -6 dBFS. goamr-wb halves
// its input and still diverges from the reference above about -12 dBFS, so
// loud frames are attenuated at once and released over roughly half a second.
const amrWidebandPeak = 16000

func (codec *amrCodec) limit(samples []int16) {
	peak := 0.0
	for _, sample := range samples {
		peak = math.Max(peak, math.Abs(float64(sample)))
	}
	target := 1.0
	if peak > amrWidebandPeak {
		target = amrWidebandPeak / peak
	}
	if target < codec.limiter {
		codec.limiter = target
	} else {
		codec.limiter += (target - codec.limiter) * 0.05
	}
	if codec.limiter >= 0.999 {
		return
	}
	for index, sample := range samples {
		samples[index] = int16(float64(sample) * codec.limiter)
	}
}

// halfBandTaps is a 31-tap Blackman-windowed sinc low-pass at 3.7 kHz for a
// 16 kHz rate: the anti-imaging filter for 8 to 16 kHz and the anti-aliasing
// filter for 16 to 8 kHz.
var halfBandTaps = func() []float64 {
	const length = 31
	const cutoff = 3700.0 / 16000.0
	taps := make([]float64, length)
	sum := 0.0
	for index := range taps {
		offset := float64(index - length/2)
		value := 2 * cutoff
		if offset != 0 {
			value = math.Sin(2*math.Pi*cutoff*offset) / (math.Pi * offset)
		}
		phase := 2 * math.Pi * float64(index) / float64(length-1)
		taps[index] = value * (0.42 - 0.5*math.Cos(phase) + 0.08*math.Cos(2*phase))
		sum += taps[index]
	}
	for index := range taps {
		taps[index] /= sum
	}
	return taps
}()

// halfBandResampler converts between 8 and 16 kHz, keeping filter history
// across frames so frame edges do not click.
type halfBandResampler struct {
	history []float64
}

func (resampler *halfBandResampler) filter(input []float64) []float64 {
	if resampler.history == nil {
		resampler.history = make([]float64, len(halfBandTaps)-1)
	}
	signal := append(append([]float64(nil), resampler.history...), input...)
	output := make([]float64, len(input))
	for index := range output {
		acc := 0.0
		for tap, weight := range halfBandTaps {
			acc += weight * signal[index+len(halfBandTaps)-1-tap]
		}
		output[index] = acc
	}
	copy(resampler.history, signal[len(signal)-len(halfBandTaps)+1:])
	return output
}

// up doubles the rate: zero-stuffing, then the low-pass with a gain of two.
func (resampler *halfBandResampler) up(samples []int16) []int16 {
	stuffed := make([]float64, len(samples)*2)
	for index, sample := range samples {
		stuffed[index*2] = 2 * float64(sample)
	}
	filtered := resampler.filter(stuffed)
	output := make([]int16, len(filtered))
	for index, value := range filtered {
		output[index] = clampPCM(value)
	}
	return output
}

// down halves the rate: the low-pass, then every second sample.
func (resampler *halfBandResampler) down(samples []int16) []int16 {
	input := make([]float64, len(samples))
	for index, sample := range samples {
		input[index] = float64(sample)
	}
	filtered := resampler.filter(input)
	output := make([]int16, len(filtered)/2)
	for index := range output {
		output[index] = clampPCM(filtered[index*2])
	}
	return output
}

func clampPCM(value float64) int16 {
	return int16(math.Max(math.MinInt16, math.Min(math.MaxInt16, math.Round(value))))
}
