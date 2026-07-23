package main

import "testing"

func TestComputeVerdictLowByDefault(t *testing.T) {
	r := &Report{}
	v := computeVerdict(r)
	if v.Level != "low" {
		t.Errorf("expected low risk for an empty report, got %s (score %d)", v.Level, v.Score)
	}
	if v.Score != 0 {
		t.Errorf("expected score 0 for an empty report, got %d", v.Score)
	}
}

func TestComputeVerdictMacrosRaiseScore(t *testing.T) {
	r := &Report{Macros: MacroResult{HasMacros: true, SuspiciousTokens: []string{"AutoOpen"}}}
	v := computeVerdict(r)
	if v.Score == 0 {
		t.Error("expected macros with suspicious tokens to raise the score above 0")
	}
}

func TestComputeVerdictHighWithMultipleSignals(t *testing.T) {
	r := &Report{
		Strings: StringsResult{Suspicious: []string{"powershell"}},
		Macros:  MacroResult{HasMacros: true, SuspiciousTokens: []string{"AutoOpen", "Shell("}},
		Packer:  PackerResult{LikelyPacked: true},
		YARA:    []YaraMatch{{Rule: "Suspicious_PowerShell_Encoded_Command"}, {Rule: "Suspicious_Process_Injection_APIs"}},
		VT:      &VTResult{Queried: true, Malicious: 40, TotalEngines: 70},
	}
	v := computeVerdict(r)
	if v.Level != "high" {
		t.Errorf("expected high risk with macros+packing+YARA+VT hits, got %s (score %d)", v.Level, v.Score)
	}
}

func TestComputeVerdictReasonsAreHumanReadable(t *testing.T) {
	r := &Report{Packer: PackerResult{LikelyPacked: true}}
	v := computeVerdict(r)
	if len(v.Reasons) == 0 {
		t.Error("expected at least one human-readable reason when packing is detected")
	}
}
