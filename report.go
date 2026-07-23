package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// computeVerdict is a transparent, additive score built only from signals
// this tool itself gathered. It is meant to help a human decide what to
// look at first -- it is not a malware/benign classification and should
// never be treated as one.
func computeVerdict(r *Report) VerdictResult {
	v := VerdictResult{}

	add := func(points int, reason string) {
		v.Score += points
		v.Reasons = append(v.Reasons, reason)
	}

	if len(r.Strings.Suspicious) > 0 {
		add(1, fmt.Sprintf("%d suspicious string(s) found", len(r.Strings.Suspicious)))
	}
	if r.Macros.HasMacros {
		add(2, "document contains macros")
		if len(r.Macros.SuspiciousTokens) > 0 {
			add(2, fmt.Sprintf("macro contains %d suspicious/auto-exec token(s)", len(r.Macros.SuspiciousTokens)))
		}
	}
	if r.Packer.LikelyPacked {
		add(2, "binary shows signs of packing/obfuscation")
	}
	if len(r.YARA) > 0 {
		add(3*len(r.YARA), fmt.Sprintf("%d YARA-lite rule(s) matched", len(r.YARA)))
	}
	if r.VT != nil && r.VT.Malicious > 0 {
		add(5, fmt.Sprintf("VirusTotal: %d/%d engines flagged as malicious", r.VT.Malicious, r.VT.TotalEngines))
	}
	if r.Behavior != nil && len(r.Behavior.NetworkEvents) > 0 {
		add(2, fmt.Sprintf("%d network syscall(s) observed during execution", len(r.Behavior.NetworkEvents)))
	}

	switch {
	case v.Score >= 8:
		v.Level = "high"
	case v.Score >= 3:
		v.Level = "medium"
	default:
		v.Level = "low"
	}
	return v
}

func renderText(r *Report) string {
	var b strings.Builder
	sep := strings.Repeat("=", 60)

	fmt.Fprintf(&b, "%s\nCodeAudit report: %s\n%s\n", sep, r.Target, sep)
	fmt.Fprintf(&b, "SHA256: %s\nMD5: %s\nSize: %d bytes\nGenerated: %s\n\n",
		r.SHA256, r.MD5, r.SizeBytes, r.GeneratedAt.Format("2006-01-02 15:04:05 MST"))

	fmt.Fprintf(&b, "-- Verdict --\nScore: %d  (%s)\n", r.Verdict.Score, strings.ToUpper(r.Verdict.Level))
	for _, reason := range r.Verdict.Reasons {
		fmt.Fprintf(&b, "  - %s\n", reason)
	}
	if len(r.Verdict.Reasons) == 0 {
		fmt.Fprintf(&b, "  - no notable signals found\n")
	}

	fmt.Fprintf(&b, "\n-- File type --\n%s (%s)\n", r.FileType.Label, r.FileType.Confidence)

	fmt.Fprintf(&b, "\n-- Strings --\n%d printable strings found", r.Strings.TotalFound)
	if len(r.Strings.Suspicious) > 0 {
		fmt.Fprintf(&b, "\nSuspicious: %s", strings.Join(r.Strings.Suspicious, ", "))
	}
	b.WriteString("\n")

	if r.PE != nil {
		fmt.Fprintf(&b, "\n-- PE metadata --\nMachine: %s\nSubsystem: %s\nCompiled: %s\nDLL: %v\nImports: %d DLLs\n",
			r.PE.Machine, r.PE.Subsystem, r.PE.TimeDateStamp.Format("2006-01-02 15:04:05"), r.PE.IsDLL, r.PE.ImportCount)
		for _, s := range r.PE.Sections {
			fmt.Fprintf(&b, "  section %-10s size=%-8d entropy=%.2f\n", s.Name, s.SizeRaw, s.Entropy)
		}
	}

	if r.ELF != nil {
		fmt.Fprintf(&b, "\n-- ELF metadata --\nClass: %s\nMachine: %s\nType: %s\nLinked libraries: %s\n",
			r.ELF.Class, r.ELF.Machine, r.ELF.Type, strings.Join(r.ELF.Libraries, ", "))
	}

	if r.Metadata.PDFInfo != nil || r.Metadata.OOXMLProps != nil || r.Metadata.ImageWidth > 0 {
		b.WriteString("\n-- Metadata --\n")
		if r.Metadata.ImageWidth > 0 {
			fmt.Fprintf(&b, "Image: %dx%d (%s)\n", r.Metadata.ImageWidth, r.Metadata.ImageHeight, r.Metadata.ImageFormat)
		}
		for k, v := range r.Metadata.PDFInfo {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
		for k, v := range r.Metadata.OOXMLProps {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}

	if r.Macros.HasMacros {
		fmt.Fprintf(&b, "\n-- Macros --\nFound (%s). %s\n", r.Macros.Source, r.Macros.Note)
		if len(r.Macros.SuspiciousTokens) > 0 {
			fmt.Fprintf(&b, "Suspicious tokens: %s\n", strings.Join(r.Macros.SuspiciousTokens, ", "))
		}
	}

	if r.Packer.LikelyPacked || len(r.Packer.Signals) > 0 {
		fmt.Fprintf(&b, "\n-- Packer heuristics --\nLikely packed: %v\n", r.Packer.LikelyPacked)
		for _, s := range r.Packer.Signals {
			fmt.Fprintf(&b, "  - %s\n", s)
		}
	}

	if len(r.YARA) > 0 {
		b.WriteString("\n-- YARA-lite matches --\n")
		for _, m := range r.YARA {
			fmt.Fprintf(&b, "  %s: %s\n", m.Rule, strings.Join(m.Matched, ", "))
		}
	}

	if r.VT != nil {
		b.WriteString("\n-- VirusTotal --\n")
		if r.VT.Error != "" {
			fmt.Fprintf(&b, "  %s\n", r.VT.Error)
		} else if r.VT.Queried {
			fmt.Fprintf(&b, "  %d/%d engines flagged malicious, %d suspicious\n", r.VT.Malicious, r.VT.TotalEngines, r.VT.Suspicious)
		}
	}

	if r.Behavior != nil {
		b.WriteString("\n-- Behavioral analysis (execution observed) --\n")
		fmt.Fprintf(&b, "Duration: %dms\n", r.Behavior.DurationMS)
		if r.Behavior.Error != "" {
			fmt.Fprintf(&b, "Note: %s\n", r.Behavior.Error)
		}
		fmt.Fprintf(&b, "Process events: %d, File events: %d, Network events: %d\n",
			len(r.Behavior.ProcessEvents), len(r.Behavior.FileEvents), len(r.Behavior.NetworkEvents))
		for _, e := range r.Behavior.NetworkEvents {
			fmt.Fprintf(&b, "  [network] %s\n", e)
		}
	}

	if len(r.Errors) > 0 {
		b.WriteString("\n-- Errors --\n")
		for _, e := range r.Errors {
			fmt.Fprintf(&b, "  - %s\n", e)
		}
	}

	b.WriteString(sep + "\n")
	return b.String()
}

func writeJSON(r *Report, path string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}
