# CodeAudit

A single Go binary that runs a battery of static (and, opt-in, dynamic)
analysis checks against a file and produces one combined report — instead
of running `file`, `strings`, `exiftool`, `olevba`, `pefile`, `strace`, and
a YARA scan separately and stitching the output together by hand.

## What it does

| Module | Rough equivalent of | What it reports |
|---|---|---|
| File type | `file` | Type via magic numbers, MIME sniffing, and heuristics |
| Strings | `strings` | Printable ASCII + UTF-16LE strings, flagged against known suspicious keywords |
| PE analysis | `pefile` | Machine type, sections, section entropy, imported DLLs |
| ELF analysis | `readelf`/`pefile` (ELF side) | Class, machine, type, linked libraries |
| Metadata | `exiftool` | Image dimensions, PDF `/Info` dictionary, OOXML `docProps/core.xml` |
| Macros | `olevba` | Detects VBA macros in OOXML and legacy OLE documents, flags auto-exec entry points |
| Packer heuristics | `DIE` (Detect It Easy) | Known packer signatures + section entropy + import-table size |
| YARA-lite | `yara` | A small built-in rule set using plain substring matching (see caveat below) |
| VirusTotal | `vt-cli` | Hash lookup only (never uploads the file), opt-in, needs your own API key |
| Behavior | `strace` | **Opt-in.** Actually runs the file and classifies syscalls into process / file / network activity |

Every run produces:
- A JSON report (`<file>.codeaudit.json` by default)
- A human-readable text report on stdout (unless `-quiet`)
- A simple, transparent additive **verdict score** (low/medium/high) built only from the signals gathered above — a triage aid, not a malware/benign classification.

## Build

```bash
go build -o codeaudit .
# or:
make build
```

## Try it immediately (no real samples needed)

```bash
make samples          # generates ./testdata with synthetic, harmless test files
./codeaudit -r testdata/
```

This creates a benign text file and script, a suspicious-looking script,
a tiny PNG, a real (harmless) ELF binary, and a synthetic macro-enabled
docx, so every module has something to find without you needing to source
real malware. See `scripts/generate_test_samples.sh`.

## Usage

```bash
./codeaudit suspicious_file.exe
./codeaudit -json out.json -quiet suspicious.docx
./codeaudit -rules ./my-yara-lite-rules/ suspicious.bin
./codeaudit -vt -vt-key $VT_API_KEY suspicious.bin

# scan every file in a directory and print a risk-sorted summary table
./codeaudit -r -summary ./some-directory/
```

When scanning more than one file, a summary table sorted by verdict score
is printed automatically at the end, so triaging a folder full of samples
doesn't require opening every individual JSON report.

### Behavioral analysis (opt-in, dangerous)

```bash
./codeaudit -execute -timeout 10s ./suspicious_script.sh
```

This **actually executes the target file** and observes its syscalls via
`strace` (must be installed and on `PATH`). This tool does not sandbox or
contain the process in any way — it only observes it.

**Only run `-execute` inside a disposable, isolated VM or container**
(a snapshot you're willing to revert), never on your primary machine.
A warning is printed every time this flag is used, and it is off by default.

## Custom YARA-lite rules

Real YARA syntax (regex, hex wildcards, the PE module, etc.) is not
supported — this is a deliberately simple plain-substring matcher so the
tool has zero build dependencies. Rule file format:

```
rule: My_Rule_Name
condition: any
strings:
- "first string to match"
- "second string to match"

rule: Another_Rule_In_The_Same_File
condition: all
strings:
- "must have this"
- "and also this"
```

A single file can define multiple rules back to back. Point `-rules` at a
directory of these files -- see `examples/rules/example.rule` for a working
sample. For real detection work, wire this project up to
[go-yara](https://github.com/hillu/go-yara) instead.

## Testing and CI

```bash
go test ./...
# or:
make test
```

The test suite covers file-type detection, string extraction (including
the suspicious-keyword filter), entropy, packer heuristics, macro
detection (both OOXML and legacy OLE), the YARA-lite rule engine, and
verdict scoring. A GitHub Actions workflow (`.github/workflows/ci.yml`)
runs `gofmt -l`, `go vet`, `go build`, and `go test` on every push and
pull request.

## License

MIT -- see `LICENSE`.

## Known limitations

- Macro extraction reads raw bytes out of `vbaProject.bin`/OLE streams
  rather than fully decompressing the VBA source (which is what `olevba`
  actually does). It's a fast triage signal, not a full macro dump.
- PDF metadata extraction handles the common uncompressed `/Info`
  dictionary case, not encrypted or fully object-stream-compressed PDFs.
- The verdict score is intentionally simple and transparent so you can see
  exactly why a file scored the way it did — it is not a machine-learning
  classifier and will have false positives/negatives like any heuristic
  tool.
