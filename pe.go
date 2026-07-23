package main

import (
	"debug/pe"
	"fmt"
	"time"
)

type PEResult struct {
	Machine       string      `json:"machine"`
	TimeDateStamp time.Time   `json:"time_date_stamp"`
	Subsystem     string      `json:"subsystem,omitempty"`
	Sections      []PESection `json:"sections"`
	ImportedDLLs  []string    `json:"imported_dlls,omitempty"`
	ImportCount   int         `json:"import_count"`
	IsDLL         bool        `json:"is_dll"`
	Error         string      `json:"error,omitempty"`
}

type PESection struct {
	Name    string  `json:"name"`
	SizeRaw uint32  `json:"size_raw"`
	Entropy float64 `json:"entropy"`
}

func analyzePE(filename string) *PEResult {
	f, err := pe.Open(filename)
	if err != nil {
		return nil // not a PE file, or unreadable; not an error worth surfacing
	}
	defer f.Close()

	res := &PEResult{
		Machine: machineToString(f.Machine),
	}

	if f.OptionalHeader != nil {
		switch oh := f.OptionalHeader.(type) {
		case *pe.OptionalHeader32:
			res.TimeDateStamp = time.Unix(int64(f.FileHeader.TimeDateStamp), 0).UTC()
			res.Subsystem = subsystemToString(oh.Subsystem)
		case *pe.OptionalHeader64:
			res.TimeDateStamp = time.Unix(int64(f.FileHeader.TimeDateStamp), 0).UTC()
			res.Subsystem = subsystemToString(oh.Subsystem)
		}
	}

	res.IsDLL = f.FileHeader.Characteristics&pe.IMAGE_FILE_DLL != 0

	for _, sec := range f.Sections {
		data, err := sec.Data()
		ent := 0.0
		if err == nil {
			ent = shannonEntropy(data)
		}
		res.Sections = append(res.Sections, PESection{
			Name:    sec.Name,
			SizeRaw: sec.Size,
			Entropy: ent,
		})
	}

	if imports, err := f.ImportedLibraries(); err == nil {
		res.ImportedDLLs = imports
		res.ImportCount = len(imports)
	}

	return res
}

func machineToString(m uint16) string {
	switch m {
	case pe.IMAGE_FILE_MACHINE_I386:
		return "x86 (32-bit)"
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "x86-64 (64-bit)"
	case pe.IMAGE_FILE_MACHINE_ARM:
		return "ARM"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "ARM64"
	default:
		return fmt.Sprintf("unknown (0x%x)", m)
	}
}

func subsystemToString(s uint16) string {
	switch s {
	case 2:
		return "Windows GUI"
	case 3:
		return "Windows Console"
	case 1:
		return "Native"
	default:
		return fmt.Sprintf("unknown (%d)", s)
	}
}
