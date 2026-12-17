package main

// Sons des notifications : courtes mélodies synthétisées en WAV, sans fichier.

import (
	"bytes"
	"encoding/binary"
	"math"
)

type note struct{ f, at, dur float64 } // Hz, ms, ms

var soundSets = map[string][]note{
	"carillon": {{880, 0, 320}, {1175, 140, 420}, {1319, 280, 650}},
	"alerte":   {{988, 0, 170}, {740, 210, 170}, {988, 420, 170}, {740, 630, 260}},
	"ding":     {{1568, 0, 750}},
	"discret":  {{660, 0, 130}, {880, 95, 200}},
	"signal":   {{523, 0, 160}, {659, 130, 160}, {784, 260, 360}},
}

const sampleRate = 22050

// soundWav renvoie le WAV du son demandé au volume donné (0 à 100), ou nil.
func soundWav(name string, vol int) []byte {
	ns, ok := soundSets[name]
	if !ok {
		return nil
	}
	if vol < 0 {
		vol = 0
	}
	if vol > 100 {
		vol = 100
	}
	end := 0.0
	for _, n := range ns {
		end = math.Max(end, n.at+n.dur)
	}
	total := int((end + 40) / 1000 * sampleRate)
	buf := make([]float64, total)
	for _, n := range ns {
		s0 := int(n.at / 1000 * sampleRate)
		ln := int(n.dur / 1000 * sampleRate)
		for i := 0; i < ln && s0+i < total; i++ {
			t := float64(i) / sampleRate
			att := math.Min(1, float64(i)/(0.006*sampleRate))
			env := att * math.Exp(-4*float64(i)/float64(ln))
			buf[s0+i] += env * (math.Sin(2*math.Pi*n.f*t) + 0.25*math.Sin(4*math.Pi*n.f*t) + 0.08*math.Sin(6*math.Pi*n.f*t))
		}
	}
	peak := 0.0
	for _, v := range buf {
		peak = math.Max(peak, math.Abs(v))
	}
	gain := 0.0
	if peak > 0 {
		gain = 0.9 / peak * float64(vol) / 100
	}
	var b bytes.Buffer
	data := total * 2
	b.WriteString("RIFF")
	binary.Write(&b, binary.LittleEndian, uint32(36+data))
	b.WriteString("WAVEfmt ")
	for _, v := range []any{uint32(16), uint16(1), uint16(1), uint32(sampleRate), uint32(sampleRate * 2), uint16(2), uint16(16)} {
		binary.Write(&b, binary.LittleEndian, v)
	}
	b.WriteString("data")
	binary.Write(&b, binary.LittleEndian, uint32(data))
	for _, v := range buf {
		binary.Write(&b, binary.LittleEndian, int16(math.Max(-32767, math.Min(32767, v*gain*32767))))
	}
	return b.Bytes()
}
