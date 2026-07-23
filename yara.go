package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
)

// This is a deliberately simplified stand-in for real YARA: it matches
// plain substrings against the file, with an "any"/"all" condition per
// rule. It does not support real YARA syntax (regex, hex wildcards, PE
// module, etc.). For production use, swap this for github.com/hillu/go-yara
// bound against libyara -- this exists so the tool has zero build
// dependencies and works the same on any machine.

type YaraRule struct {
	Name      string
	Condition string // "any" or "all"
	Strings   []string
}

type YaraMatch struct {
	Rule    string   `json:"rule"`
	Matched []string `json:"matched_strings"`
}

// builtinRules cover generic, widely-known indicators. They are meant as
// examples of the format, not a serious detection ruleset.
var builtinRules = []YaraRule{
	{
		Name:      "Suspicious_PowerShell_Encoded_Command",
		Condition: "any",
		Strings:   []string{"-enc ", "-EncodedCommand", "FromBase64String", "IEX(", "Invoke-Expression"},
	},
	{
		Name:      "Suspicious_Office_AutoExec_Macro",
		Condition: "any",
		Strings:   []string{"AutoOpen", "Document_Open", "Workbook_Open", "Shell(", "CreateObject(\"WScript.Shell\")"},
	},
	{
		Name:      "Suspicious_Process_Injection_APIs",
		Condition: "any",
		Strings:   []string{"CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory", "NtUnmapViewOfSection"},
	},
	{
		Name:      "Suspicious_Download_And_Execute",
		Condition: "any",
		Strings:   []string{"URLDownloadToFile", "certutil -urlcache", "bitsadmin /transfer"},
	},
}

// loadCustomRules reads a directory of simple rule files. A single file
// may contain multiple rules back to back. Format:
//
//	rule: Rule_Name
//	condition: any
//	strings:
//	- "first string"
//	- "second string"
//
//	rule: Another_Rule
//	condition: all
//	strings:
//	- "must have this"
//	- "and this"
func loadCustomRules(dir string) []YaraRule {
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var rules []YaraRule
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}

		var current *YaraRule
		finish := func() {
			if current != nil && current.Name != "" && len(current.Strings) > 0 {
				rules = append(rules, *current)
			}
		}

		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			switch {
			case strings.HasPrefix(line, "rule:"):
				finish() // close out whatever rule came before this one
				current = &YaraRule{Condition: "any"}
				current.Name = strings.TrimSpace(strings.TrimPrefix(line, "rule:"))
			case strings.HasPrefix(line, "condition:"):
				if current != nil {
					current.Condition = strings.TrimSpace(strings.TrimPrefix(line, "condition:"))
				}
			case strings.HasPrefix(line, "- "):
				if current != nil {
					s := strings.TrimPrefix(line, "- ")
					s = strings.Trim(s, `"`)
					current.Strings = append(current.Strings, s)
				}
			}
		}
		finish() // close out the last rule in the file
		f.Close()
	}
	return rules
}

func runYaraRules(filename string, customRulesDir string) []YaraMatch {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil
	}

	rules := append(append([]YaraRule{}, builtinRules...), loadCustomRules(customRulesDir)...)

	var matches []YaraMatch
	for _, rule := range rules {
		var hit []string
		for _, s := range rule.Strings {
			if bytes.Contains(data, []byte(s)) {
				hit = append(hit, s)
			}
		}
		switch rule.Condition {
		case "all":
			if len(hit) == len(rule.Strings) && len(rule.Strings) > 0 {
				matches = append(matches, YaraMatch{Rule: rule.Name, Matched: hit})
			}
		default: // "any"
			if len(hit) > 0 {
				matches = append(matches, YaraMatch{Rule: rule.Name, Matched: hit})
			}
		}
	}
	return matches
}
