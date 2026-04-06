package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"dpp-test/internal/store"
)

var ErrUsage = errors.New("invalid command usage")

type App struct {
	store   *store.Store
	logPath string
}

func New(dbPath, logPath string) (*App, error) {
	st, err := store.New(dbPath)
	if err != nil {
		return nil, err
	}
	return &App{store: st, logPath: logPath}, nil
}

func (a *App) Place(args []string) error {
	fs := flag.NewFlagSet("place", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	typeVal := fs.String("type", "", "honeytoken type: file|credential")
	pathVal := fs.String("path", "", "file path")
	contentVal := fs.String("content", "", "file content")
	targetVal := fs.String("target", "", "credential target: registry|browser")
	nameVal := fs.String("name", "", "registry key name")
	passwordVal := fs.String("password", "", "registry password")
	urlVal := fs.String("url", "", "browser url")
	loginVal := fs.String("login", "", "browser login")

	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}

	switch *typeVal {
	case "file":
		if *pathVal == "" {
			return fmt.Errorf("%w: --path is required for type=file", ErrUsage)
		}
		return a.placeFile(*pathVal, *contentVal)
	case "credential":
		switch *targetVal {
		case "registry":
			if *nameVal == "" {
				return fmt.Errorf("%w: --name is required for target=registry", ErrUsage)
			}
			return a.placeRegistry(*nameVal, *passwordVal)
		case "browser":
			if *urlVal == "" || *loginVal == "" {
				return fmt.Errorf("%w: --url and --login are required for target=browser", ErrUsage)
			}
			return a.placeBrowser(*urlVal, *loginVal)
		default:
			return fmt.Errorf("%w: --target must be registry|browser when --type=credential", ErrUsage)
		}
	default:
		return fmt.Errorf("%w: --type must be file|credential", ErrUsage)
	}
}

func (a *App) placeFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return err
	}
	meta, err := inspectPath(path)
	if err != nil {
		return err
	}
	token := store.Honeytoken{
		Type:        "file",
		Target:      "filesystem",
		Name:        filepath.Base(path),
		Path:        path,
		ContentHash: meta.Hash,
		MtimeNS:     meta.Mtime.UnixNano(),
		AtimeNS:     meta.Atime.UnixNano(),
		Status:      "active",
	}
	if err := a.store.UpsertToken(token); err != nil {
		return err
	}
	fmt.Printf("placed file honeytoken: %s\n", path)
	return nil
}

func (a *App) placeRegistry(name, password string) error {
	path := registryMarkerPath(name)
	payload := fmt.Sprintf("name=%s\npassword=%s\n", name, password)

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(payload), 0o600); err != nil {
		return err
	}
	meta, err := inspectPath(path)
	if err != nil {
		return err
	}
	token := store.Honeytoken{
		Type:        "credential",
		Target:      "registry",
		Name:        name,
		Path:        path,
		ContentHash: meta.Hash,
		MtimeNS:     meta.Mtime.UnixNano(),
		AtimeNS:     meta.Atime.UnixNano(),
		Status:      "active",
	}
	if err := a.store.UpsertToken(token); err != nil {
		return err
	}
	fmt.Printf("placed registry honeytoken marker: %s\n", path)
	return nil
}

func (a *App) placeBrowser(url, login string) error {
	path := browserMarkerPath(url, login)
	payload := fmt.Sprintf("url=%s\nlogin=%s\n", url, login)

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(payload), 0o600); err != nil {
		return err
	}
	meta, err := inspectPath(path)
	if err != nil {
		return err
	}
	token := store.Honeytoken{
		Type:        "credential",
		Target:      "browser",
		Name:        fmt.Sprintf("%s@%s", login, url),
		Path:        path,
		ContentHash: meta.Hash,
		MtimeNS:     meta.Mtime.UnixNano(),
		AtimeNS:     meta.Atime.UnixNano(),
		Status:      "active",
	}
	if err := a.store.UpsertToken(token); err != nil {
		return err
	}
	fmt.Printf("placed browser credential marker: %s\n", path)
	return nil
}

func (a *App) Check() error {
	tokens, err := a.store.ListTokens()
	if err != nil {
		return err
	}
	if len(tokens) == 0 {
		fmt.Println("no honeytokens found")
		return nil
	}

	var logf *os.File
	var enc *json.Encoder
	defer func() {
		if logf != nil {
			_ = logf.Close()
		}
	}()

	for _, t := range tokens {
		action, compromised, next, err := evaluateToken(t)
		if err != nil {
			return err
		}

		if compromised && t.Status == "active" && next.Status == "compromised" {
			if enc == nil {
				logf, err = openActivationLog(a.logPath)
				if err != nil {
					return err
				}
				enc = json.NewEncoder(logf)
			}
			event := store.ActivationEvent{
				Timestamp: time.Now().UTC().Format(time.RFC3339),
				Type:      tokenEventType(t),
				Name:      t.Name,
				Action:    action,
				Status:    "compromised",
			}
			if err := enc.Encode(event); err != nil {
				return err
			}
		}

		if err := a.store.UpdateState(next); err != nil {
			return err
		}
	}

	fmt.Println("check completed")
	return nil
}

func (a *App) List() error {
	tokens, err := a.store.ListTokens()
	if err != nil {
		return err
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(w, "ID\tTYPE\tTARGET\tNAME\tSTATUS\tPATH"); err != nil {
		return err
	}
	for _, t := range tokens {
		if _, err := fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\n", t.ID, t.Type, t.Target, t.Name, t.Status, t.Path); err != nil {
			return err
		}
	}
	return w.Flush()
}

type fileMeta struct {
	Hash  string
	Mtime time.Time
	Atime time.Time
}

func inspectPath(path string) (fileMeta, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return fileMeta{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return fileMeta{}, err
	}
	mtime, atime, err := fileTimes(info)
	if err != nil {
		return fileMeta{}, err
	}
	h := sha256.Sum256(b)
	return fileMeta{Hash: hex.EncodeToString(h[:]), Mtime: mtime, Atime: atime}, nil
}

func evaluateToken(t store.Honeytoken) (action string, compromised bool, next store.Honeytoken, err error) {
	next = t
	info, statErr := os.Stat(t.Path)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			next.Status = "compromised"
			return "deleted", true, next, nil
		}
		return "", false, next, statErr
	}

	mtime, atime, err := fileTimes(info)
	if err != nil {
		return "", false, next, err
	}

	switch {
	case t.Type == "file":
		meta, err := inspectPath(t.Path)
		if err != nil {
			return "", false, next, err
		}
		next.MtimeNS = meta.Mtime.UnixNano()
		next.AtimeNS = meta.Atime.UnixNano()
		next.ContentHash = meta.Hash

		if t.ContentHash != meta.Hash || t.MtimeNS != meta.Mtime.UnixNano() {
			next.Status = "compromised"
			return "modified", true, next, nil
		}
		if meta.Atime.UnixNano() > t.AtimeNS {
			next.Status = "compromised"
			return "read", true, next, nil
		}
		return "", false, next, nil

	case t.Target == "registry":
		meta, err := inspectPath(t.Path)
		if err != nil {
			return "", false, next, err
		}
		next.MtimeNS = meta.Mtime.UnixNano()
		next.AtimeNS = meta.Atime.UnixNano()
		next.ContentHash = meta.Hash
		if t.ContentHash != meta.Hash {
			next.Status = "compromised"
			return "modified", true, next, nil
		}
		return "", false, next, nil

	case t.Target == "browser":
		next.MtimeNS = mtime.UnixNano()
		next.AtimeNS = atime.UnixNano()
		if atime.UnixNano() > t.AtimeNS {
			next.Status = "compromised"
			return "read", true, next, nil
		}
		return "", false, next, nil
	default:
		return "", false, next, fmt.Errorf("unsupported token type/target: %s/%s", t.Type, t.Target)
	}
}

func tokenEventType(t store.Honeytoken) string {
	if t.Type == "file" {
		return "file"
	}
	if t.Target == "registry" {
		return "registry"
	}
	return "browser_credential"
}

func openActivationLog(configuredPath string) (*os.File, error) {
	if configuredPath != "" {
		return openLogAt(configuredPath)
	}
	primary := "/var/log/honeypot/activations.log"
	if f, err := openLogAt(primary); err == nil {
		return f, nil
	} else if !errors.Is(err, fs.ErrPermission) {
		return nil, err
	}

	fallback := filepath.Join(homeDir(), ".honeypot", "logs", "activations.log")
	return openLogAt(fallback)
}

func openLogAt(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
}

func homeDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	return h
}

func registryMarkerPath(name string) string {
	safe := sanitize(name)
	return filepath.Join(homeDir(), ".honeypot", "registry", safe+".marker")
}

func browserMarkerPath(url, login string) string {
	safe := sanitize(login + "_" + url)
	return filepath.Join(homeDir(), ".honeypot", "browser", safe+".cred")
}

func sanitize(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "token"
	}
	var b strings.Builder
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
			continue
		}
		b.WriteByte('_')
	}
	return b.String()
}
