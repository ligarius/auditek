package findings

import (
	"database/sql"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

type Finding struct {
	ID        int64
	ScanID    string
	RuleID    string
	RuleName  string
	Target    string
	Severity  string
	CVE       string
	Impact    string
	Evidence  string
	Timestamp time.Time
}

type Scan struct {
	ID        string
	Type      string
	Target    string
	StartedAt time.Time
	Stealth   bool
}

type Store struct {
	db *sql.DB
}

func Open() (*Store, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	return OpenAt(filepath.Join(home, ".auditek", "auditek.db"))
}

func OpenAt(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, err
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	schema := `
	CREATE TABLE IF NOT EXISTS scans (
		id TEXT PRIMARY KEY,
		type TEXT NOT NULL,
		target TEXT NOT NULL,
		started_at DATETIME NOT NULL,
		stealth BOOLEAN NOT NULL DEFAULT 0
	);

	CREATE TABLE IF NOT EXISTS findings (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id TEXT NOT NULL,
		rule_id TEXT NOT NULL,
		rule_name TEXT NOT NULL,
		target TEXT NOT NULL,
		severity TEXT NOT NULL,
		cve TEXT,
		impact TEXT,
		evidence TEXT,
		timestamp DATETIME NOT NULL,
		FOREIGN KEY (scan_id) REFERENCES scans(id)
	);

	CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
	`
	_, err := s.db.Exec(schema)
	return err
}

func (s *Store) SaveScan(scan Scan) error {
	_, err := s.db.Exec(
		`INSERT INTO scans (id, type, target, started_at, stealth) VALUES (?, ?, ?, ?, ?)`,
		scan.ID, scan.Type, scan.Target, scan.StartedAt, scan.Stealth,
	)
	return err
}

func (s *Store) GetScan(id string) (Scan, bool, error) {
	var sc Scan
	err := s.db.QueryRow(`SELECT id, type, target, started_at, stealth FROM scans WHERE id = ?`, id).
		Scan(&sc.ID, &sc.Type, &sc.Target, &sc.StartedAt, &sc.Stealth)
	if err == sql.ErrNoRows {
		return Scan{}, false, nil
	}
	if err != nil {
		return Scan{}, false, err
	}
	return sc, true, nil
}

func (s *Store) SaveFindings(scanID string, fs []Finding) error {
	_, err := s.SaveFindingsWithIDs(scanID, fs)
	return err
}

// SaveFindingsWithIDs devuelve los IDs insertados en el mismo orden que fs,
// para poder vincular cada finding con su evidencia (p.ej. tool_calls del agente).
func (s *Store) SaveFindingsWithIDs(scanID string, fs []Finding) ([]int64, error) {
	if len(fs) == 0 {
		return nil, nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}

	stmt, err := tx.Prepare(
		`INSERT INTO findings (scan_id, rule_id, rule_name, target, severity, cve, impact, evidence, timestamp)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
	)
	if err != nil {
		tx.Rollback()
		return nil, err
	}
	defer stmt.Close()

	ids := make([]int64, 0, len(fs))
	for _, f := range fs {
		res, err := stmt.Exec(scanID, f.RuleID, f.RuleName, f.Target, f.Severity, f.CVE, f.Impact, f.Evidence, f.Timestamp)
		if err != nil {
			tx.Rollback()
			return nil, err
		}
		id, err := res.LastInsertId()
		if err != nil {
			tx.Rollback()
			return nil, err
		}
		ids = append(ids, id)
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return ids, nil
}

func (s *Store) GetFindingsByScan(scanID string) ([]Finding, error) {
	rows, err := s.db.Query(
		`SELECT id, scan_id, rule_id, rule_name, target, severity, cve, impact, evidence, timestamp
		 FROM findings WHERE scan_id = ? ORDER BY severity`,
		scanID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []Finding
	for rows.Next() {
		var f Finding
		if err := rows.Scan(&f.ID, &f.ScanID, &f.RuleID, &f.RuleName, &f.Target, &f.Severity, &f.CVE, &f.Impact, &f.Evidence, &f.Timestamp); err != nil {
			return nil, err
		}
		results = append(results, f)
	}
	return results, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}
