package main

import (
	"math"
	"testing"
)

func TestShannonEntropyEmpty(t *testing.T) {
	if got := shannonEntropy(nil); got != 0 {
		t.Errorf("entropy of nil data = %v, want 0", got)
	}
}

func TestShannonEntropyAllSameByte(t *testing.T) {
	data := make([]byte, 1000)
	for i := range data {
		data[i] = 0x41
	}
	got := shannonEntropy(data)
	if got != 0 {
		t.Errorf("entropy of a constant byte stream = %v, want 0", got)
	}
}

func TestShannonEntropyUniform(t *testing.T) {
	// One occurrence of every possible byte value: maximally uneven data
	// still has to reach entropy 8 in the limit as sample size grows.
	// With exactly 256 distinct values equally represented, entropy should
	// be exactly log2(256) = 8.
	data := make([]byte, 256)
	for i := 0; i < 256; i++ {
		data[i] = byte(i)
	}
	got := shannonEntropy(data)
	want := 8.0
	if math.Abs(got-want) > 0.001 {
		t.Errorf("entropy of a uniform byte distribution = %v, want %v", got, want)
	}
}

func TestShannonEntropyOrdering(t *testing.T) {
	low := shannonEntropy([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaab"))
	high := shannonEntropy([]byte{0x00, 0x4a, 0xff, 0x13, 0x88, 0x2c, 0x91, 0xd4, 0x5e, 0x7b, 0x03, 0xf0})
	if !(low < high) {
		t.Errorf("expected repetitive data (%v) to have lower entropy than varied data (%v)", low, high)
	}
}
