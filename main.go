// CodeAudit runs a battery of static (and, opt-in, dynamic) analysis
// checks against a single file and produces one combined report, instead
// of the analyst running file/strings/exiftool/olevba/pefile/YARA/VT/strace
// separately by hand.
package main

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func main() {
	var (
		jsonOut     = flag.String("json", "", "path to write the JSON report (only valid for a single target); default: <filename>.codeaudit.json")
		quiet       = flag.Bool("quiet", false, "suppress the per-file text report on stdout (still writes JSON)")
		recursive   = flag.Bool("r", false, "if a target is a directory, walk it and analyze every regular file inside")
		summary     = flag.Bool("summary", false, "print a one-line-per-file summary table at the end (automatic when scanning more than one file)")
		rulesDir    = flag.String("rules", "", "directory of custom YARA-lite rule files")
		useVT       = flag.Bool("vt", false, "query VirusTotal for each file's hash (needs an API key)")
		vtKey       = flag.String("vt-key", os.Getenv("VT_API_KEY"), "VirusTotal API key (defaults to $VT_API_KEY)")
		execute     = flag.Bool("execute", false, "DANGEROUS: actually run each target under strace to observe process/file/network activity. Only use in an isolated VM/container.")
		execTimeout = flag.Duration("timeout", 10*time.Second, "max time to let a target run under -execute")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "CodeAudit -- combined static/dynamic file analysis\n\nUsage:\n  codeaudit [flags] <file-or-directory> [more ...]\n\nFlags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(1)
	}

	targets, err := resolveTargets(flag.Args(), *recursive)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	if *jsonOut != "" && len(targets) > 1 {
		fmt.Fprintln(os.Stderr, "error: -json can only be used with a single target; omit it to get <filename>.codeaudit.json per file")
		os.Exit(1)
	}

	opts := analyzeOptions{
		rulesDir:    *rulesDir,
		useVT:       *useVT,
		vtKey:       *vtKey,
		execute:     *execute,
		execTimeout: *execTimeout,
	}

	exitCode := 0
	var reports []*Report

	for _, target := range targets {
		report, err := analyzeFile(target, opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error analyzing %s: %v\n", target, err)
			exitCode = 1
			continue
		}
		reports = append(reports, report)

		outPath := *jsonOut
		if outPath == "" {
			outPath = target + ".codeaudit.json"
		}
		if err := writeJSON(report, outPath); err != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to write JSON report for %s: %v\n", target, err)
		} else {
			fmt.Fprintf(os.Stderr, "JSON report written to %s\n", outPath)
		}

		if !*quiet {
			fmt.Print(renderText(report))
		}
	}

	if (*summary || len(targets) > 1) && len(reports) > 0 {
		fmt.Print(renderSummaryTable(reports))
	}

	os.Exit(exitCode)
}

type analyzeOptions struct {
	rulesDir    string
	useVT       bool
	vtKey       string
	execute     bool
	execTimeout time.Duration
}

// resolveTargets expands any directory arguments (when -r is set) into the
// list of regular files inside them, skipping this tool's own JSON reports
// and dotfiles so a repeated run over the same directory doesn't re-analyze
// its own output.
func resolveTargets(args []string, recursive bool) ([]string, error) {
	var out []string
	for _, arg := range args {
		info, err := os.Stat(arg)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			out = append(out, arg)
			continue
		}
		if !recursive {
			return nil, fmt.Errorf("%s is a directory (pass -r to scan directories recursively)", arg)
		}
		err = filepath.WalkDir(arg, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			name := d.Name()
			if strings.HasSuffix(name, ".codeaudit.json") || strings.HasPrefix(name, ".") {
				return nil
			}
			out = append(out, path)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func analyzeFile(target string, opts analyzeOptions) (*Report, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a directory, not a file", target)
	}

	sha256sum, md5sum, err := hashFile(target)
	if err != nil {
		return nil, err
	}

	report := &Report{
		Target:      target,
		SHA256:      sha256sum,
		MD5:         md5sum,
		SizeBytes:   info.Size(),
		GeneratedAt: time.Now().UTC(),
	}

	report.FileType = detectFileType(target)
	report.Strings = extractStrings(target)
	report.PE = analyzePE(target)
	report.ELF = analyzeELF(target)
	report.Metadata = extractMetadata(target, report.FileType)
	report.Macros = detectMacros(target, report.FileType)
	report.Packer = analyzePacking(target, report.PE)
	report.YARA = runYaraRules(target, opts.rulesDir)

	if opts.useVT {
		report.VT = queryVirusTotal(sha256sum, opts.vtKey)
	}

	if opts.execute {
		report.Behavior = runBehaviorAnalysis(target, opts.execTimeout)
	}

	report.Verdict = computeVerdict(report)

	return report, nil
}

func hashFile(path string) (sha256Hex, md5Hex string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", err
	}
	defer f.Close()

	sh := sha256.New()
	mh := md5.New()
	w := io.MultiWriter(sh, mh)
	if _, err := io.Copy(w, f); err != nil {
		return "", "", err
	}
	return hex.EncodeToString(sh.Sum(nil)), hex.EncodeToString(mh.Sum(nil)), nil
}

// renderSummaryTable gives a fast, sorted-by-risk overview when scanning
// many files at once -- the whole point being that a folder full of
// suspicious samples shouldn't require opening every single JSON report.
func renderSummaryTable(reports []*Report) string {
	sorted := make([]*Report, len(reports))
	copy(sorted, reports)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Verdict.Score > sorted[j].Verdict.Score
	})

	var b strings.Builder
	b.WriteString("\nSummary (sorted by verdict score):\n")
	fmt.Fprintf(&b, "%-6s %-8s %-40s %s\n", "SCORE", "LEVEL", "FILE", "TYPE")
	for _, r := range sorted {
		fmt.Fprintf(&b, "%-6d %-8s %-40s %s\n", r.Verdict.Score, r.Verdict.Level, truncateMiddle(r.Target, 40), r.FileType.Label)
	}
	return b.String()
}

func truncateMiddle(s string, max int) string {
	if len(s) <= max {
		return s
	}
	half := (max - 3) / 2
	return s[:half] + "..." + s[len(s)-half:]
}
