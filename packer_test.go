package main

import "testing"

func TestAnalyzePackingKnownSignature(t *testing.T) {
	path := writeTemp(t, "packed.bin", []byte("some header bytes UPX! more bytes after"))
	res := analyzePacking(path, nil)
	if !res.LikelyPacked {
		t.Error("expected LikelyPacked=true when a known packer signature is present")
	}
	if res.KnownSignature != "UPX" {
		t.Errorf("expected KnownSignature=UPX, got %q", res.KnownSignature)
	}
}

func TestAnalyzePackingNoSignature(t *testing.T) {
	path := writeTemp(t, "clean.bin", []byte("nothing suspicious here at all"))
	res := analyzePacking(path, nil)
	if res.LikelyPacked {
		t.Errorf("expected LikelyPacked=false for a clean file with no PE data, got signals: %v", res.Signals)
	}
}

func TestAnalyzePackingHighEntropySections(t *testing.T) {
	path := writeTemp(t, "irrelevant.bin", []byte("irrelevant, since PE sections drive this check"))
	pe := &PEResult{
		Sections: []PESection{
			{Name: ".text", SizeRaw: 1000, Entropy: 3.2},
			{Name: ".packed", SizeRaw: 1000, Entropy: 7.9},
		},
		ImportCount: 50,
	}
	res := analyzePacking(path, pe)
	if !res.LikelyPacked {
		t.Error("expected LikelyPacked=true when a section has entropy above the threshold")
	}
}

func TestAnalyzePackingSmallImportTable(t *testing.T) {
	path := writeTemp(t, "irrelevant2.bin", []byte("irrelevant"))
	pe := &PEResult{
		Sections:    []PESection{{Name: ".text", SizeRaw: 1000, Entropy: 4.0}},
		ImportCount: 1,
	}
	res := analyzePacking(path, pe)
	if !res.LikelyPacked {
		t.Error("expected LikelyPacked=true when the import table is suspiciously small")
	}
}
