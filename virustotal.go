package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type VTResult struct {
	Queried       bool   `json:"queried"`
	Malicious     int    `json:"malicious_detections,omitempty"`
	Suspicious    int    `json:"suspicious_detections,omitempty"`
	TotalEngines  int    `json:"total_engines,omitempty"`
	PermalinkNote string `json:"note,omitempty"`
	Error         string `json:"error,omitempty"`
}

// queryVirusTotal looks up a file hash (never uploads the file itself) via
// the VT v3 API. Requires the caller's own API key. Free-tier keys are
// rate-limited to 4 requests/minute -- this tool makes exactly one.
func queryVirusTotal(sha256, apiKey string) *VTResult {
	if apiKey == "" {
		return &VTResult{Queried: false, Error: "no API key provided (set VT_API_KEY or pass --vt-key)"}
	}

	client := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequest("GET", "https://www.virustotal.com/api/v3/files/"+sha256, nil)
	if err != nil {
		return &VTResult{Queried: true, Error: err.Error()}
	}
	req.Header.Set("x-apikey", apiKey)

	resp, err := client.Do(req)
	if err != nil {
		return &VTResult{Queried: true, Error: err.Error()}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return &VTResult{Queried: true, PermalinkNote: "hash not found in VirusTotal (file may be new/unique, not necessarily benign)"}
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return &VTResult{Queried: true, Error: fmt.Sprintf("VT returned HTTP %d: %s", resp.StatusCode, string(body))}
	}

	var parsed struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats struct {
					Malicious  int `json:"malicious"`
					Suspicious int `json:"suspicious"`
					Harmless   int `json:"harmless"`
					Undetected int `json:"undetected"`
				} `json:"last_analysis_stats"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return &VTResult{Queried: true, Error: "failed to parse VT response: " + err.Error()}
	}

	stats := parsed.Data.Attributes.LastAnalysisStats
	return &VTResult{
		Queried:      true,
		Malicious:    stats.Malicious,
		Suspicious:   stats.Suspicious,
		TotalEngines: stats.Malicious + stats.Suspicious + stats.Harmless + stats.Undetected,
	}
}
