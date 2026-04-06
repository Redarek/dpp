package e2e

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

type activationEvent struct {
	Timestamp string `json:"timestamp"`
	Type      string `json:"type"`
	Name      string `json:"name"`
	Action    string `json:"action"`
	Status    string `json:"status"`
}

func TestAgentE2E_FileHoneytokensLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("skip e2e test in short mode")
	}

	projectRoot := projectRootFromThisFile(t)
	workDir := t.TempDir()
	binPath := filepath.Join(workDir, "agent"+exeSuffix())
	dbPath := filepath.Join(workDir, "honeypot.db")
	logPath := filepath.Join(workDir, "activations.log")

	build := exec.Command("go", "build", "-o", binPath, "./cmd/agent")
	build.Dir = projectRoot
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build failed: %v\n%s", err, out)
	}

	filesDir := filepath.Join(workDir, "files")
	if err := os.MkdirAll(filesDir, 0o755); err != nil {
		t.Fatalf("mkdir files dir: %v", err)
	}

	file1 := filepath.Join(filesDir, "hp-delete.txt")
	file2 := filepath.Join(filesDir, "hp-modify.txt")
	file3 := filepath.Join(filesDir, "hp-move.txt")
	file4 := filepath.Join(filesDir, "hp-untouched.txt")

	placeFile(t, binPath, dbPath, logPath, file1, "alpha")
	placeFile(t, binPath, dbPath, logPath, file2, "beta")
	placeFile(t, binPath, dbPath, logPath, file3, "gamma")
	placeFile(t, binPath, dbPath, logPath, file4, "delta")

	if err := os.Remove(file1); err != nil {
		t.Fatalf("remove file1: %v", err)
	}
	if err := os.WriteFile(file2, []byte("beta-modified"), 0o600); err != nil {
		t.Fatalf("modify file2: %v", err)
	}
	movedFile3 := filepath.Join(filesDir, "hp-move-new-location.txt")
	if err := os.Rename(file3, movedFile3); err != nil {
		t.Fatalf("move file3: %v", err)
	}

	runAgent(t, binPath, dbPath, logPath, "check")

	events := readEvents(t, logPath)
	if len(events) != 3 {
		t.Fatalf("expected 3 activation events, got %d: %+v", len(events), events)
	}

	byName := make(map[string]activationEvent, len(events))
	for _, e := range events {
		byName[e.Name] = e
		if e.Status != "compromised" {
			t.Fatalf("unexpected status for %s: %s", e.Name, e.Status)
		}
	}

	assertAction(t, byName, filepath.Base(file1), "deleted")
	assertAction(t, byName, filepath.Base(file2), "modified")
	assertAction(t, byName, filepath.Base(file3), "deleted")
	if _, ok := byName[filepath.Base(file4)]; ok {
		t.Fatalf("untouched honeypot unexpectedly logged: %s", filepath.Base(file4))
	}
}

func placeFile(t *testing.T, binPath, dbPath, logPath, path, content string) {
	t.Helper()
	runAgent(t, binPath, dbPath, logPath, "place", "--type=file", "--path="+path, "--content="+content)
}

func runAgent(t *testing.T, binPath, dbPath, logPath string, args ...string) {
	t.Helper()
	fullArgs := []string{"--db-path", dbPath, "--log-path", logPath}
	fullArgs = append(fullArgs, args...)

	cmd := exec.Command(binPath, fullArgs...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("agent command failed: %v\nargs: %v\noutput:\n%s", err, fullArgs, out)
	}
}

func readEvents(t *testing.T, logPath string) []activationEvent {
	t.Helper()
	f, err := os.Open(logPath)
	if err != nil {
		t.Fatalf("open log file: %v", err)
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	out := make([]activationEvent, 0)
	for sc.Scan() {
		var e activationEvent
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("decode log line: %v; line=%q", err, sc.Text())
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan log file: %v", err)
	}
	return out
}

func assertAction(t *testing.T, events map[string]activationEvent, name, wantAction string) {
	t.Helper()
	e, ok := events[name]
	if !ok {
		t.Fatalf("expected event for %s not found", name)
	}
	if e.Action != wantAction {
		t.Fatalf("unexpected action for %s: got %q, want %q", name, e.Action, wantAction)
	}
	if e.Type != "file" {
		t.Fatalf("unexpected type for %s: got %q, want %q", name, e.Type, "file")
	}
}

func projectRootFromThisFile(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve current file location")
	}
	root := filepath.Dir(filepath.Dir(file))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("cannot resolve project root from %s: %v", file, err)
	}
	return root
}

func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}
