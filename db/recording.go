package db

// RetestRecording is one retest video recording row.
type RetestRecording struct {
	ID        int64  `json:"id"`
	FindingID int64  `json:"finding_id"`
	RetestID  int64  `json:"retest_id"`
	TaskID    int64  `json:"task_id"`
	Status    string `json:"status"`
	Command   string `json:"command"`
	Path      string `json:"path"`
	Hash      string `json:"hash"`
	CreatedAt string `json:"created_at"`
}

// CreateRetestRecording inserts a pending recording row.
func (s *AssetStore) CreateRetestRecording(findingID, retestID, taskID int64, command string) (int64, error) {
	var id int64
	err := s.db.QueryRow(`INSERT INTO retest_recordings(finding_id, retest_id, task_id, status, command)
		VALUES ($1,$2,$3,'pending',$4) RETURNING id`, findingID, retestID, taskID, command).Scan(&id)
	return id, err
}

// UpdateRetestRecording stores the outcome; discarded recordings keep no path.
func (s *AssetStore) UpdateRetestRecording(id int64, status, path, hash string) error {
	if status == "discarded" {
		path, hash = "", ""
	}
	_, err := s.db.Exec(`UPDATE retest_recordings SET status=$2, path=$3, hash=$4 WHERE id=$1`, id, status, path, hash)
	return err
}

// ListRetestRecordings returns a finding's recordings newest first.
func (s *AssetStore) ListRetestRecordings(findingID int64) ([]RetestRecording, error) {
	rows, err := s.db.Query(`SELECT id, finding_id, retest_id, task_id, status, command, path, hash, COALESCE(created_at::text,'')
		FROM retest_recordings WHERE finding_id=$1 ORDER BY created_at DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RetestRecording
	for rows.Next() {
		var r RetestRecording
		if err := rows.Scan(&r.ID, &r.FindingID, &r.RetestID, &r.TaskID, &r.Status, &r.Command, &r.Path, &r.Hash, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
