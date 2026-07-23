package main

import (
	"os"
	"strings"
)

type StringsResult struct {
	TotalFound  int      `json:"total_found"`
	Suspicious  []string `json:"suspicious"`   // strings matching known IOC-ish keywords
	SampleASCII []string `json:"sample_ascii"` // capped sample so reports stay readable
	SampleUTF16 []string `json:"sample_utf16"`
	Truncated   bool     `json:"truncated"`
}

const minStringLen = 4
const maxSampleStrings = 40

// suspiciousKeywords is intentionally limited to well-known, generic
// indicators (API names, common LOLBins, network/scripting markers) that
// appear across public threat-intel write-ups. It is a triage aid, not a
// detection engine.
var suspiciousKeywords = []string{
	"cmd.exe", "powershell", "rundll32", "regsvr32", "mshta", "wscript", "cscript",
	"CreateRemoteThread", "VirtualAlloc", "WriteProcessMemory", "ShellExecute",
	"URLDownloadToFile", "InternetOpen", "WinExec", "GetProcAddress", "LoadLibrary",
	"http://", "https://", "AutoOpen", "Document_Open", "Shell(",
	"base64", "eval(", "Invoke-Expression", "-enc ", "certutil",
}

func extractStrings(filename string) StringsResult {
	data, err := os.ReadFile(filename)
	if err != nil {
		return StringsResult{}
	}

	ascii := extractASCIIStrings(data)
	utf16 := extractUTF16Strings(data)

	res := StringsResult{
		TotalFound: len(ascii) + len(utf16),
	}

	seen := map[string]bool{}
	for _, s := range append(append([]string{}, ascii...), utf16...) {
		low := strings.ToLower(s)
		for _, kw := range suspiciousKeywords {
			if strings.Contains(low, strings.ToLower(kw)) && !seen[s] {
				res.Suspicious = append(res.Suspicious, s)
				seen[s] = true
				break
			}
		}
	}

	if len(ascii) > maxSampleStrings {
		res.SampleASCII = ascii[:maxSampleStrings]
		res.Truncated = true
	} else {
		res.SampleASCII = ascii
	}
	if len(utf16) > maxSampleStrings {
		res.SampleUTF16 = utf16[:maxSampleStrings]
		res.Truncated = true
	} else {
		res.SampleUTF16 = utf16
	}

	return res
}

func extractASCIIStrings(data []byte) []string {
	var out []string
	var cur []byte
	flush := func() {
		if len(cur) >= minStringLen {
			out = append(out, string(cur))
		}
		cur = cur[:0]
	}
	for _, b := range data {
		if b >= 32 && b <= 126 {
			cur = append(cur, b)
		} else {
			flush()
		}
	}
	flush()
	return out
}

// extractUTF16Strings pulls out printable UTF-16LE strings, common in
// Windows binaries and PowerShell-encoded payloads.
func extractUTF16Strings(data []byte) []string {
	var out []string
	var cur []byte
	flush := func() {
		if len(cur) >= minStringLen {
			out = append(out, string(cur))
		}
		cur = cur[:0]
	}
	for i := 0; i+1 < len(data); i += 2 {
		lo, hi := data[i], data[i+1]
		if hi == 0 && lo >= 32 && lo <= 126 {
			cur = append(cur, lo)
		} else {
			flush()
		}
	}
	flush()
	return out
}
