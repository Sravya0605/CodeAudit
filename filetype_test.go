package main

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}
	return path
}

func TestDetectFileType(t *testing.T) {
	cases := []struct {
		name     string
		filename string
		data     []byte
		want     string
	}{
		{"PNG", "sample.png", []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n', 0, 0, 0}, "PNG image"},
		{"JPEG", "sample.jpg", []byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 0}, "JPEG image"},
		{"ELF", "sample.elf", []byte{0x7F, 'E', 'L', 'F', 2, 1, 1, 0}, "ELF executable"},
		{"PE", "sample.exe", []byte("MZ\x90\x00\x03\x00\x00\x00"), "PE executable (Windows EXE/DLL)"},
		{"PDF", "sample.pdf", []byte("%PDF-1.4\n%..."), "PDF document"},
		{"shebang", "sample.sh", []byte("#!/bin/bash\necho hi\n"), "script: #!/bin/bash"},
		{"docx", "sample.docx", append([]byte("PK\x03\x04"), make([]byte, 10)...), "Microsoft Word document (DOCX)"},
		{"plain text", "sample.txt", []byte("just some normal ascii text"), "text/plain; charset=utf-8"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTemp(t, tc.filename, tc.data)
			got := detectFileType(path)
			if got.Label != tc.want {
				t.Errorf("detectFileType(%s) = %q, want %q", tc.filename, got.Label, tc.want)
			}
		})
	}
}

func TestDetectFileTypeEmptyFile(t *testing.T) {
	path := writeTemp(t, "empty", []byte{})
	got := detectFileType(path)
	if got.Label != "empty file" {
		t.Errorf("expected empty file label, got %q", got.Label)
	}
}

func TestDetectFileTypeMissingFile(t *testing.T) {
	got := detectFileType(filepath.Join(t.TempDir(), "does-not-exist"))
	if got.Confidence != "error" {
		t.Errorf("expected confidence=error for a missing file, got %+v", got)
	}
}
