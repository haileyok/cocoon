package server

import (
	"context"
)

// isTakenDown reports whether an account is taken down.
func (s *Server) isTakenDown(did string) (bool, error) {
	var rows []struct{ TakedownRef *string }
	if err := s.db.Raw(context.Background(), "SELECT takedown_ref FROM repos WHERE did = ?", nil, did).Scan(&rows).Error; err != nil {
		return false, err
	}
	return len(rows) > 0 && rows[0].TakedownRef != nil, nil
}
