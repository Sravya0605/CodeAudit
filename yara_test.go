package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunYaraRulesBuiltin(t *testing.T) {
	path := writeTemp(t, "sample.ps1", []byte("start of file -EncodedCommand payload end of file"))
	matches := runYaraRules(path, "")
	found := false
	for _, m := range matches {
		if m.Rule == "Suspicious_PowerShell_Encoded_Command" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected Suspicious_PowerShell_Encoded_Command to match, got %+v", matches)
	}
}

func TestRunYaraRulesNoMatch(t *testing.T) {
	path := writeTemp(t, "clean.txt", []byte("nothing interesting in here"))
	matches := runYaraRules(path, "")
	if len(matches) != 0 {
		t.Errorf("expected no matches on a clean file, got %+v", matches)
	}
}

func TestLoadCustomRulesAnyCondition(t *testing.T) {
	dir := t.TempDir()
	ruleFile := filepath.Join(dir, "custom.rule")
	content := "rule: My_Custom_Rule\ncondition: any\nstrings:\n- \"needle_one\"\n- \"needle_two\"\n"
	if err := os.WriteFile(ruleFile, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	target := writeTemp(t, "target.bin", []byte("hay hay hay needle_one hay hay"))
	matches := runYaraRules(target, dir)

	found := false
	for _, m := range matches {
		if m.Rule == "My_Custom_Rule" {
			found = true
			if len(m.Matched) != 1 || m.Matched[0] != "needle_one" {
				t.Errorf("expected exactly one matched string (needle_one), got %v", m.Matched)
			}
		}
	}
	if !found {
		t.Error("expected custom rule to match with condition=any and one of two strings present")
	}
}

func TestLoadCustomRulesMultipleRulesPerFile(t *testing.T) {
	dir := t.TempDir()
	ruleFile := filepath.Join(dir, "multi.rule")
	content := "rule: First_Rule\ncondition: any\nstrings:\n- \"one\"\n\nrule: Second_Rule\ncondition: any\nstrings:\n- \"two\"\n"
	if err := os.WriteFile(ruleFile, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	target := writeTemp(t, "target.bin", []byte("contains two but not the other word"))
	matches := runYaraRules(target, dir)

	var names []string
	for _, m := range matches {
		names = append(names, m.Rule)
	}
	foundSecond := false
	foundFirst := false
	for _, n := range names {
		if n == "Second_Rule" {
			foundSecond = true
		}
		if n == "First_Rule" {
			foundFirst = true
		}
	}
	if !foundSecond {
		t.Errorf("expected Second_Rule to match, got matches: %v", names)
	}
	if foundFirst {
		t.Errorf("First_Rule should not match ('one' is not present), got matches: %v", names)
	}
}

func TestLoadCustomRulesAllCondition(t *testing.T) {
	dir := t.TempDir()
	ruleFile := filepath.Join(dir, "custom_all.rule")
	content := "rule: Needs_Both\ncondition: all\nstrings:\n- \"alpha\"\n- \"beta\"\n"
	if err := os.WriteFile(ruleFile, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	onlyAlpha := writeTemp(t, "only_alpha.bin", []byte("alpha but no other marker"))
	matches := runYaraRules(onlyAlpha, dir)
	for _, m := range matches {
		if m.Rule == "Needs_Both" {
			t.Errorf("condition=all rule should not match when only one string is present")
		}
	}

	both := writeTemp(t, "both.bin", []byte("alpha and beta both present"))
	matches = runYaraRules(both, dir)
	found := false
	for _, m := range matches {
		if m.Rule == "Needs_Both" {
			found = true
		}
	}
	if !found {
		t.Error("condition=all rule should match when both strings are present")
	}
}
