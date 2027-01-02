package db

// AnchorEdge is one exploration_anchors(node_id, asset_id) link.
type AnchorEdge struct {
	NodeID  int64 `json:"node_id"`
	AssetID int64 `json:"asset_id"`
}

// Anchors returns all node→asset anchor edges for this exploration.
func (s *ExplorationStore) Anchors() ([]AnchorEdge, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT a.node_id, a.asset_id
FROM exploration_anchors a
JOIN exploration_nodes n ON n.id = a.node_id
WHERE n.exploration_id=$1
ORDER BY a.node_id, a.asset_id`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AnchorEdge
	for rows.Next() {
		var e AnchorEdge
		if err := rows.Scan(&e.NodeID, &e.AssetID); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// NodeAssetIDs returns the anchored asset ids for one exploration node.
func (s *ExplorationStore) NodeAssetIDs(nodeID int64) ([]int64, error) {
	if s == nil || s.db == nil || nodeID <= 0 {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT a.asset_id FROM exploration_anchors a
JOIN exploration_nodes n ON n.id=a.node_id
WHERE a.node_id=$1 AND n.exploration_id=$2 ORDER BY a.asset_id`, nodeID, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// AssetAnchorNodeIDs returns exploration node ids anchored to one asset within
// this exploration.
func (s *ExplorationStore) AssetAnchorNodeIDs(assetID int64) ([]int64, error) {
	if s == nil || s.db == nil || assetID <= 0 {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT a.node_id FROM exploration_anchors a
JOIN exploration_nodes n ON n.id=a.node_id
WHERE a.asset_id=$1 AND n.exploration_id=$2 ORDER BY a.node_id`, assetID, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
