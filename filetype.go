package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

type FileTypeResult struct {
	Label      string `json:"label"`
	MIMEType   string `json:"mime_type,omitempty"`
	Confidence string `json:"confidence"` // "magic-number", "mime-sniff", "heuristic"
}

// detectFileType identifies a file's type using magic numbers first,
// falling back to Go's MIME sniffer, then a plain ASCII/binary heuristic.
func detectFileType(filename string) FileTypeResult {
	f, err := os.Open(filename)
	if err != nil {
		return FileTypeResult{Label: fmt.Sprintf("error opening file: %v", err), Confidence: "error"}
	}
	defer f.Close()

	buf := make([]byte, 8192)
	n, err := f.Read(buf)
	if err != nil && err != io.EOF {
		return FileTypeResult{Label: fmt.Sprintf("error reading file: %v", err), Confidence: "error"}
	}
	buf = buf[:n]

	if n == 0 {
		return FileTypeResult{Label: "empty file", Confidence: "magic-number"}
	}

	switch {
	case bytes.HasPrefix(buf, []byte{0x7F, 'E', 'L', 'F'}):
		return FileTypeResult{Label: "ELF executable", Confidence: "magic-number"}
	case bytes.HasPrefix(buf, []byte{0xFF, 0xD8, 0xFF}):
		return FileTypeResult{Label: "JPEG image", Confidence: "magic-number"}
	case bytes.HasPrefix(buf, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'}):
		return FileTypeResult{Label: "PNG image", Confidence: "magic-number"}
	case bytes.HasPrefix(buf, []byte("GIF87a")) || bytes.HasPrefix(buf, []byte("GIF89a")):
		return FileTypeResult{Label: "GIF image", Confidence: "magic-number"}
	case bytes.HasPrefix(buf, []byte("MZ")):
		return FileTypeResult{Label: "PE executable (Windows EXE/DLL)", Confidence: "magic-number"}
	case bytes.HasPrefix(buf, []byte("PK\x03\x04")):
		ext := strings.ToLower(filepath.Ext(filename))
		switch ext {
		case ".docx":
			return FileTypeResult{Label: "Microsoft Word document (DOCX)", Confidence: "magic-number"}
		case ".xlsx":
			return FileTypeResult{Label: "Microsoft Excel spreadsheet (XLSX)", Confidence: "magic-number"}
		case ".pptx":
			return FileTypeResult{Label: "Microsoft PowerPoint presentation (PPTX)", Confidence: "magic-number"}
		case ".jar":
			return FileTypeResult{Label: "Java archive (JAR)", Confidence: "magic-number"}
		case ".xlsm", ".docm", ".pptm":
			return FileTypeResult{Label: "Macro-enabled Office document (OOXML)", Confidence: "magic-number"}
		default:
			return FileTypeResult{Label: "ZIP-based archive", Confidence: "magic-number"}
		}
	case bytes.HasPrefix(buf, []byte("%PDF-")):
		return FileTypeResult{Label: "PDF document", Confidence: "magic-number"}
	case bytes.HasPrefix(buf, []byte{0x42, 0x4D}):
		return FileTypeResult{Label: "BMP image", Confidence: "magic-number"}
	case bytes.HasPrefix(buf, []byte{0x25, 0x21}):
		return FileTypeResult{Label: "PostScript file", Confidence: "magic-number"}
	case bytes.HasPrefix(buf, []byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")):
		return FileTypeResult{Label: "Microsoft Office document (pre-2007, OLE/CFBF)", Confidence: "magic-number"}
	case bytes.HasPrefix(buf, []byte{0x1F, 0x8B, 0x08}):
		return FileTypeResult{Label: "GZIP compressed data", Confidence: "magic-number"}
	case bytes.HasPrefix(buf, []byte("\x52\x61\x72\x21\x1A\x07")):
		return FileTypeResult{Label: "RAR archive", Confidence: "magic-number"}
	case bytes.HasPrefix(buf, []byte("\x37\x7A\xBC\xAF\x27\x1C")):
		return FileTypeResult{Label: "7-Zip archive", Confidence: "magic-number"}
	case bytes.HasPrefix(buf, []byte("#!")):
		line := string(bytes.SplitN(buf, []byte("\n"), 2)[0])
		return FileTypeResult{Label: fmt.Sprintf("script: %s", strings.TrimSpace(line)), Confidence: "magic-number"}
	}

	mimeType := http.DetectContentType(buf)
	if mimeType != "application/octet-stream" {
		return FileTypeResult{Label: mimeType, MIMEType: mimeType, Confidence: "mime-sniff"}
	}

	isText := true
	for _, b := range buf {
		if (b < 32 || b > 126) && b != 9 && b != 10 && b != 13 {
			isText = false
			break
		}
	}
	if isText {
		return FileTypeResult{Label: "ASCII text", Confidence: "heuristic"}
	}

	return FileTypeResult{Label: "binary data", Confidence: "heuristic"}
}
