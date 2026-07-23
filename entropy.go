package main

import "math"

// shannonEntropy returns a value between 0 (uniform/empty) and 8 (fully
// random byte distribution). High entropy in an executable section is a
// classic (if imperfect) signal of packing or encryption.
func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	entropy := 0.0
	total := float64(len(data))
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}
