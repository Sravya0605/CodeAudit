package main

import (
	"bytes"
	"fmt"
	"os"
)

type PackerResult struct {
	LikelyPacked   bool     `json:"likely_packed"`
	Signals        []string `json:"signals,omitempty"`
	KnownSignature string   `json:"known_signature,omitempty"`
}

// packerSignatures are well-known, widely published byte markers that
// packers/protectors leave in section names or headers. This list is
// intentionally small and only covers ubiquitous, non-exotic tools.
var packerSignatures = map[string]string{
	"UPX!":       "UPX",
	"UPX0":       "UPX",
	"ASPack":     "ASPack",
	".aspack":    "ASPack",
	"PECompact2": "PECompact",
	"FSG!":       "FSG",
	"MEW":        "MEW",
}

const highEntropyThreshold = 7.2 // out of a max of 8.0

func analyzePacking(filename string, pe *PEResult) PackerResult {
	res := PackerResult{}

	data, err := os.ReadFile(filename)
	if err == nil {
		for sig, name := range packerSignatures {
			if bytes.Contains(data, []byte(sig)) {
				res.KnownSignature = name
				res.LikelyPacked = true
				res.Signals = append(res.Signals, "matched known packer signature: "+name)
				break
			}
		}
	}

	if pe != nil {
		highEntropySections := 0
		for _, sec := range pe.Sections {
			if sec.Entropy >= highEntropyThreshold {
				highEntropySections++
			}
		}
		if highEntropySections > 0 {
			res.LikelyPacked = true
			res.Signals = append(res.Signals, fmt.Sprintf("%d section(s) with entropy >= %.1f (possible packing/encryption)", highEntropySections, highEntropyThreshold))
		}
		if pe.ImportCount > 0 && pe.ImportCount <= 2 {
			res.LikelyPacked = true
			res.Signals = append(res.Signals, "unusually small import table, typical of packed binaries that resolve imports at runtime")
		}
	}

	return res
}
