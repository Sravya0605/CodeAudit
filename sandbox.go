package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"
)

// BehaviorResult is the "dynamic analysis" side of the tool: what the
// sample actually did when run, as opposed to what static analysis infers
// it might do. This is the piece that makes claims like "monitored process
// execution, file activity, and network connections" literally true.
type BehaviorResult struct {
	Executed      bool           `json:"executed"`
	DurationMS    int64          `json:"duration_ms"`
	ProcessEvents []string       `json:"process_events,omitempty"`
	FileEvents    []string       `json:"file_events,omitempty"`
	NetworkEvents []string       `json:"network_events,omitempty"`
	SyscallCounts map[string]int `json:"syscall_counts,omitempty"`
	Error         string         `json:"error,omitempty"`
	SafetyNote    string         `json:"safety_note"`
}

const behaviorSafetyNote = "This runs the target file. Only enable --execute inside an isolated VM or container you are willing to lose (e.g. a snapshot you can revert), never on your primary machine. This tool provides no sandboxing on its own -- it observes syscalls via strace, it does not contain or restrict them."

var processSyscalls = map[string]bool{"execve": true, "fork": true, "vfork": true, "clone": true, "clone3": true, "wait4": true, "kill": true, "exit_group": true}
var fileSyscalls = map[string]bool{"open": true, "openat": true, "creat": true, "unlink": true, "unlinkat": true, "rename": true, "renameat": true, "mkdir": true, "write": true, "read": true}
var networkSyscalls = map[string]bool{"socket": true, "connect": true, "bind": true, "listen": true, "accept": true, "sendto": true, "recvfrom": true, "getaddrinfo": true}

// strace -f prefixes every line with either "[pid 1234] " (for a child
// process) or a bare "1234  " (for whichever process owns that line),
// followed by an optional "HH:MM:SS.ffffff " timestamp from -tt, and then
// the actual "syscall(args) = retval" text.
var pidPrefixRe = regexp.MustCompile(`^(?:\[pid\s+\d+\]|\d+)\s+`)
var syscallLineRe = regexp.MustCompile(`^(?:\d+:\d+:\d+(?:\.\d+)?\s+)?(\w+)\((.*?)\)\s*=\s*(-?\d+|0x[0-9a-f]+)`)

// runBehaviorAnalysis requires strace(1) to be installed and on PATH
// (present by default on virtually every Linux distro and in most malware
// sandbox base images). It refuses to run unless explicitly asked to.
func runBehaviorAnalysis(target string, timeout time.Duration) *BehaviorResult {
	fmt.Fprintln(os.Stderr, "WARNING:", behaviorSafetyNote)

	if _, err := exec.LookPath("strace"); err != nil {
		return &BehaviorResult{Error: "strace not found on PATH -- install it, or run this inside a container image that has it", SafetyNote: behaviorSafetyNote}
	}

	// execve (and therefore strace) requires a path containing a slash for
	// bare filenames; a plain "target.sh" would otherwise be searched for
	// on $PATH and (usually) fail to be found.
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return &BehaviorResult{Error: err.Error(), SafetyNote: behaviorSafetyNote}
	}
	target = absTarget

	traceFile, err := os.CreateTemp("", "codeaudit-strace-*.log")
	if err != nil {
		return &BehaviorResult{Error: err.Error(), SafetyNote: behaviorSafetyNote}
	}
	traceFile.Close()
	defer os.Remove(traceFile.Name())

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(ctx, "strace",
		"-f", "-tt", "-s", "256",
		"-e", "trace=process,file,network",
		"-o", traceFile.Name(),
		"--", target)
	cmd.Stdout = nil
	cmd.Stderr = nil

	runErr := cmd.Run()
	duration := time.Since(start)

	res := &BehaviorResult{
		Executed:      true,
		DurationMS:    duration.Milliseconds(),
		SyscallCounts: map[string]int{},
		SafetyNote:    behaviorSafetyNote,
	}
	if ctx.Err() == context.DeadlineExceeded {
		res.Error = fmt.Sprintf("execution timed out after %s and was killed", timeout)
	} else if runErr != nil {
		// The target may legitimately exit non-zero; that's not a tool error,
		// so we only note it rather than treating it as fatal.
		res.Error = fmt.Sprintf("target process exited with: %v", runErr)
	}

	f, err := os.Open(traceFile.Name())
	if err != nil {
		return res
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := pidPrefixRe.ReplaceAllString(scanner.Text(), "")
		m := syscallLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name, args := m[1], m[2]
		res.SyscallCounts[name]++

		switch {
		case processSyscalls[name]:
			res.ProcessEvents = append(res.ProcessEvents, fmt.Sprintf("%s(%s)", name, truncateArgs(args)))
		case fileSyscalls[name]:
			res.FileEvents = append(res.FileEvents, fmt.Sprintf("%s(%s)", name, truncateArgs(args)))
		case networkSyscalls[name]:
			res.NetworkEvents = append(res.NetworkEvents, fmt.Sprintf("%s(%s)", name, truncateArgs(args)))
		}
	}

	res.ProcessEvents = capList(res.ProcessEvents, 30)
	res.FileEvents = capList(res.FileEvents, 30)
	res.NetworkEvents = capList(res.NetworkEvents, 30)

	return res
}

func truncateArgs(args string) string {
	if len(args) > 120 {
		return args[:120] + "..."
	}
	return args
}

func capList(list []string, max int) []string {
	if len(list) > max {
		return append(list[:max], fmt.Sprintf("... (%d more truncated)", len(list)-max))
	}
	return list
}
