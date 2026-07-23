package main

import (
	"archive/zip"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"os"
	"regexp"
	"strings"
)

type MetadataResult struct {
	ImageWidth  int               `json:"image_width,omitempty"`
	ImageHeight int               `json:"image_height,omitempty"`
	ImageFormat string            `json:"image_format,omitempty"`
	PDFInfo     map[string]string `json:"pdf_info,omitempty"`
	OOXMLProps  map[string]string `json:"ooxml_properties,omitempty"`
}

func extractMetadata(filename string, ft FileTypeResult) MetadataResult {
	res := MetadataResult{}

	switch {
	case strings.Contains(ft.Label, "JPEG"), strings.Contains(ft.Label, "PNG"), strings.Contains(ft.Label, "GIF"), strings.Contains(ft.Label, "BMP"):
		if f, err := os.Open(filename); err == nil {
			defer f.Close()
			if cfg, format, err := image.DecodeConfig(f); err == nil {
				res.ImageWidth = cfg.Width
				res.ImageHeight = cfg.Height
				res.ImageFormat = format
			}
		}

	case strings.Contains(ft.Label, "PDF"):
		res.PDFInfo = extractPDFInfo(filename)

	case strings.Contains(ft.Label, "DOCX"), strings.Contains(ft.Label, "XLSX"), strings.Contains(ft.Label, "PPTX"), strings.Contains(ft.Label, "OOXML"):
		res.OOXMLProps = extractOOXMLProps(filename)
	}

	return res
}

// extractPDFInfo does a lightweight scan for the classic /Info dictionary
// keys. It is not a full PDF parser (no handling of encrypted or heavily
// compressed object streams), but it catches the common case.
func extractPDFInfo(filename string) map[string]string {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	fields := map[string]string{
		"Title": "Title", "Author": "Author", "Creator": "Creator",
		"Producer": "Producer", "CreationDate": "CreationDate", "ModDate": "ModDate",
	}
	for key, label := range fields {
		re := regexp.MustCompile(`/` + key + `\s*\(([^)]*)\)`)
		if m := re.FindSubmatch(data); m != nil {
			out[label] = strings.TrimSpace(string(m[1]))
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// extractOOXMLProps reads docProps/core.xml, present in every well-formed
// docx/xlsx/pptx, which stores author, timestamps, and revision info --
// often useful for attribution or spotting template reuse in phishing docs.
func extractOOXMLProps(filename string) map[string]string {
	zr, err := zip.OpenReader(filename)
	if err != nil {
		return nil
	}
	defer zr.Close()

	for _, f := range zr.File {
		if f.Name != "docProps/core.xml" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil
		}
		defer rc.Close()

		buf, err := io.ReadAll(rc)
		if err != nil {
			return nil
		}

		out := map[string]string{}
		tags := []string{"dc:creator", "cp:lastModifiedBy", "dcterms:created", "dcterms:modified", "dc:title"}
		for _, tag := range tags {
			re := regexp.MustCompile(`<` + tag + `[^>]*>([^<]*)</` + tag + `>`)
			if m := re.FindSubmatch(buf); m != nil {
				out[tag] = strings.TrimSpace(string(m[1]))
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}
	return nil
}
