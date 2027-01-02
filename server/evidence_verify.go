package server

import (
	"io"
	"net/http"

	"github.com/syrex1013/ThreatX/evidence"
)

// verifyEvidenceBundle verifies an uploaded signed evidence bundle zip: Ed25519
// manifest signature and every manifest file hash.
func (s *Server) verifyEvidenceBundle(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeErr(w, 400, "cannot read bundle: "+err.Error())
		return
	}
	manifest, err := evidence.VerifyZip(raw)
	if err != nil {
		writeJSON(w, 200, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"valid": true, "manifest": manifest})
}
