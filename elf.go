package main

import (
	"debug/elf"
)

type ELFResult struct {
	Class       string   `json:"class"`
	Machine     string   `json:"machine"`
	Type        string   `json:"type"`
	Interpreter string   `json:"interpreter,omitempty"`
	Sections    []string `json:"sections,omitempty"`
	Libraries   []string `json:"libraries,omitempty"`
}

func analyzeELF(filename string) *ELFResult {
	f, err := elf.Open(filename)
	if err != nil {
		return nil
	}
	defer f.Close()

	res := &ELFResult{
		Class:   f.Class.String(),
		Machine: f.Machine.String(),
		Type:    f.Type.String(),
	}

	for _, sec := range f.Sections {
		if sec.Name != "" {
			res.Sections = append(res.Sections, sec.Name)
		}
	}

	if libs, err := f.ImportedLibraries(); err == nil {
		res.Libraries = libs
	}

	return res
}
