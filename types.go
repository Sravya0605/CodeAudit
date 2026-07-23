package main

import "time"

// Report is the single aggregated output of every analysis module.
// This is the object that gets rendered as text and/or dumped as JSON.
type Report struct {
	Target      string    `json:"target"`
	SHA256      string    `json:"sha256"`
	MD5         string    `json:"md5"`
	SizeBytes   int64     `json:"size_bytes"`
	GeneratedAt time.Time `json:"generated_at"`

	FileType FileTypeResult  `json:"file_type"`
	Strings  StringsResult   `json:"strings"`
	PE       *PEResult       `json:"pe,omitempty"`
	ELF      *ELFResult      `json:"elf,omitempty"`
	Metadata MetadataResult  `json:"metadata"`
	Macros   MacroResult     `json:"macros"`
	Packer   PackerResult    `json:"packer_heuristics"`
	YARA     []YaraMatch     `json:"yara_matches"`
	VT       *VTResult       `json:"virustotal,omitempty"`
	Behavior *BehaviorResult `json:"behavior,omitempty"`

	Errors []string `json:"errors,omitempty"`

	// Verdict is a simple, transparent, additive risk score, not a claim of
	// ground truth. It exists to help a human prioritize what to look at
	// first, not to replace their judgment.
	Verdict VerdictResult `json:"verdict"`
}

type VerdictResult struct {
	Score   int      `json:"score"`
	Level   string   `json:"level"` // low / medium / high
	Reasons []string `json:"reasons"`
}
