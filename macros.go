package main

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"strings"
)

type MacroResult struct {
	HasMacros        bool     `json:"has_macros"`
	Source           string   `json:"source,omitempty"` // "ooxml" or "ole"
	SuspiciousTokens []string `json:"suspicious_tokens,omitempty"`
	Note             string   `json:"note,omitempty"`
}

// autoExecKeywords are VBA auto-execution entry points; their presence
// doesn't prove malice (plenty of legitimate templates use them) but it's
// the single most useful triage signal for a document.
var autoExecKeywords = []string{
	"AutoOpen", "AutoClose", "AutoExec", "Document_Open", "Workbook_Open",
	"Auto_Open", "Document_Close",
}

func detectMacros(filename string, ft FileTypeResult) MacroResult {
	switch {
	case strings.Contains(ft.Label, "DOCX"), strings.Contains(ft.Label, "XLSX"), strings.Contains(ft.Label, "PPTX"), strings.Contains(ft.Label, "OOXML"):
		return detectOOXMLMacros(filename)
	case strings.Contains(ft.Label, "pre-2007"):
		return detectOLEMacros(filename)
	}
	return MacroResult{}
}

func detectOOXMLMacros(filename string) MacroResult {
	zr, err := zip.OpenReader(filename)
	if err != nil {
		return MacroResult{}
	}
	defer zr.Close()

	var vbaBlob []byte
	for _, f := range zr.File {
		if strings.Contains(f.Name, "vbaProject.bin") {
			rc, err := f.Open()
			if err != nil {
				continue
			}
			buf, err := io.ReadAll(rc)
			rc.Close()
			if err != nil {
				continue
			}
			vbaBlob = buf
			break
		}
	}

	if vbaBlob == nil {
		return MacroResult{HasMacros: false}
	}

	res := MacroResult{HasMacros: true, Source: "ooxml"}
	res.SuspiciousTokens = scanBlobForKeywords(vbaBlob)
	res.Note = "vbaProject.bin is stored in a compressed OLE format; tokens are found via raw scanning, not full decompilation. For a full source dump, a real olevba pass is still worthwhile."
	return res
}

func detectOLEMacros(filename string) MacroResult {
	data, err := os.ReadFile(filename)
	if err != nil {
		return MacroResult{}
	}
	// Legacy OLE macro streams are named "Macros" or carry the _VBA_PROJECT
	// marker; both show up as plain ASCII inside the CFBF container even
	// without parsing the storage tree properly.
	if bytes.Contains(data, []byte("Macros")) || bytes.Contains(data, []byte("_VBA_PROJECT")) || bytes.Contains(data, []byte("VBA")) {
		res := MacroResult{HasMacros: true, Source: "ole"}
		res.SuspiciousTokens = scanBlobForKeywords(data)
		return res
	}
	return MacroResult{HasMacros: false}
}

func scanBlobForKeywords(data []byte) []string {
	var found []string
	seen := map[string]bool{}
	for _, kw := range append(append([]string{}, autoExecKeywords...), suspiciousKeywords...) {
		if bytes.Contains(data, []byte(kw)) && !seen[kw] {
			found = append(found, kw)
			seen[kw] = true
		}
	}
	return found
}
