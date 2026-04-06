package store

import (
	"database/sql"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

type Honeytoken struct {
	ID          int64
	Type        string
	Target      string
	Name        string
	Path        string
	ContentHash string
	MtimeNS     int64
	AtimeNS     int64
	Status      string
	CreatedAt   string
	UpdatedAt   string
}

type ActivationEvent struct {
	Timestamp string `json:"timestamp"`
	Type      string `json:"type"`
	Name      string `json:"name"`
	Action    string `json:"action"`
	Status    string `json:"status"`
}

type Store struct {
	db *sql.DB
}

func New(dbPath string) (*Store, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)

	st := &Store{db: db}
	if err := st.init(); err != nil {
		return nil, err
	}
	return st, nil
}

func (s *Store) init() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS honeytokens (
id INTEGER PRIMARY KEY AUTOINCREMENT,
type TEXT NOT NULL,
target TEXT NOT NULL,
name TEXT NOT NULL,
path TEXT NOT NULL UNIQUE,
content_hash TEXT,
mtime_ns INTEGER NOT NULL,
atime_ns INTEGER NOT NULL,
status TEXT NOT NULL,
created_at TEXT NOT NULL,
updated_at TEXT NOT NULL
);
`)
	return err
}

func (s *Store) UpsertToken(t Honeytoken) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.Exec(`
INSERT INTO honeytokens(type, target, name, path, content_hash, mtime_ns, atime_ns, status, created_at, updated_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(path) DO UPDATE SET
type=excluded.type,
target=excluded.target,
name=excluded.name,
content_hash=excluded.content_hash,
mtime_ns=excluded.mtime_ns,
atime_ns=excluded.atime_ns,
status=excluded.status,
updated_at=excluded.updated_at;
`, t.Type, t.Target, t.Name, t.Path, t.ContentHash, t.MtimeNS, t.AtimeNS, t.Status, now, now)
	return err
}

func (s *Store) ListTokens() ([]Honeytoken, error) {
	rows, err := s.db.Query(`
SELECT id, type, target, name, path, content_hash, mtime_ns, atime_ns, status, created_at, updated_at
FROM honeytokens
ORDER BY id;
`)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = rows.Close()
	}()

	out := make([]Honeytoken, 0)
	for rows.Next() {
		var t Honeytoken
		if err := rows.Scan(&t.ID, &t.Type, &t.Target, &t.Name, &t.Path, &t.ContentHash, &t.MtimeNS, &t.AtimeNS, &t.Status, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) UpdateState(t Honeytoken) error {
	if t.ID == 0 {
		return fmt.Errorf("token ID is required for state update")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.Exec(`
UPDATE honeytokens
SET content_hash=?, mtime_ns=?, atime_ns=?, status=?, updated_at=?
WHERE id=?;
`, t.ContentHash, t.MtimeNS, t.AtimeNS, t.Status, now, t.ID)
	return err
}
