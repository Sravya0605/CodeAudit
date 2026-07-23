package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func buildTestOOXML(t *testing.T, vbaContent string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.docx")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	zw := zip.NewWriter(f)
	if vbaContent != "" {
		w, err := zw.Create("word/vbaProject.bin")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(vbaContent)); err != nil {
			t.Fatal(err)
		}
	}
	w, err := zw.Create("word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("<document/>"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDetectOOXMLMacrosPresent(t *testing.T) {
	path := buildTestOOXML(t, "fake ole header AutoOpen Shell(\"cmd.exe\") more bytes")
	res := detectMacros(path, FileTypeResult{Label: "Microsoft Word document (DOCX)"})
	if !res.HasMacros {
		t.Fatal("expected HasMacros=true when vbaProject.bin is present")
	}
	if res.Source != "ooxml" {
		t.Errorf("expected source=ooxml, got %q", res.Source)
	}
	if len(res.SuspiciousTokens) == 0 {
		t.Error("expected AutoOpen/Shell( to be flagged as suspicious tokens")
	}
}

func TestDetectOOXMLMacrosAbsent(t *testing.T) {
	path := buildTestOOXML(t, "")
	res := detectMacros(path, FileTypeResult{Label: "Microsoft Word document (DOCX)"})
	if res.HasMacros {
		t.Error("expected HasMacros=false when there is no vbaProject.bin")
	}
}

func TestDetectOLEMacros(t *testing.T) {
	path := writeTemp(t, "legacy.doc", []byte("\xD0\xCF\x11\xE0some bytes _VBA_PROJECT more bytes Document_Open"))
	res := detectMacros(path, FileTypeResult{Label: "Microsoft Office document (pre-2007, OLE/CFBF)"})
	if !res.HasMacros {
		t.Fatal("expected HasMacros=true when _VBA_PROJECT marker is present")
	}
	if res.Source != "ole" {
		t.Errorf("expected source=ole, got %q", res.Source)
	}
}

func TestDetectMacrosIrrelevantFileType(t *testing.T) {
	path := writeTemp(t, "image.png", []byte{0x89, 'P', 'N', 'G'})
	res := detectMacros(path, FileTypeResult{Label: "PNG image"})
	if res.HasMacros {
		t.Error("expected no macro detection to run against an unrelated file type")
	}
}
