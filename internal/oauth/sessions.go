package oauth

import (
	"sort"
	"strings"
	"time"

	"github.com/vmhq/vmhq-mcp/internal/logger"
)

// SessionSummary is the non-secret inventory entry returned by vmhq_sessions.
type SessionSummary struct {
	ClientID   string   `json:"clientId"`
	ClientName string   `json:"clientName,omitempty"`
	Actor      string   `json:"actor"`
	Subject    string   `json:"subject,omitempty"`
	Scopes     []string `json:"scopes"`
	ExpiresAt  string   `json:"expiresAt"`
	Renewable  bool     `json:"renewable"`
	FamilyID   string   `json:"familyId,omitempty"`
}

// RevokeFilter specifies which sessions to revoke.
type RevokeFilter struct {
	Actor    string
	ClientID string
	All      bool
}

// ListSessions returns active sessions sorted by expiry without leaking tokens or hashes.
func (s *Store) ListSessions(nowMs ...int64) []SessionSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := s.nowMs()
	if len(nowMs) > 0 && nowMs[0] > 0 {
		now = nowMs[0]
	}

	renewableFamilies := make(map[string]struct{})
	for _, rt := range s.refreshTokens {
		if rt.ExpiresAt > now {
			renewableFamilies[rt.FamilyID] = struct{}{}
		}
	}

	sessions := make([]SessionSummary, 0, len(s.accessTokens))
	for _, tok := range s.accessTokens {
		if tok.ExpiresAt <= now {
			continue
		}
		var clientName string
		if c, ok := s.clients[tok.ClientID]; ok {
			clientName = c.ClientName
		}
		var subject string
		if tok.Identity != nil {
			subject = tok.Identity.Subject
		}
		_, renewable := renewableFamilies[tok.FamilyID]
		if tok.FamilyID == "" {
			renewable = false
		}
		sessions = append(sessions, SessionSummary{
			ClientID:   tok.ClientID,
			ClientName: clientName,
			Actor:      ActorFor(tok.Identity),
			Subject:    subject,
			Scopes:     append([]string(nil), tok.Scopes...),
			ExpiresAt:  time.UnixMilli(tok.ExpiresAt).UTC().Format("2006-01-02T15:04:05.000Z"),
			Renewable:  renewable,
			FamilyID:   tok.FamilyID,
		})
	}

	sort.Slice(sessions, func(i, j int) bool {
		return sessions[i].ExpiresAt < sessions[j].ExpiresAt
	})
	return sessions
}

// RevokeSessions drops matching access and refresh tokens together.
func (s *Store) RevokeSessions(filter RevokeFilter) int {
	actor := strings.ToLower(strings.TrimSpace(filter.Actor))
	matches := func(clientID string, identity *Identity) bool {
		if filter.All {
			return true
		}
		if filter.ClientID != "" && clientID == filter.ClientID {
			return true
		}
		if actor != "" {
			if identity != nil {
				if strings.ToLower(identity.Subject) == actor || strings.ToLower(identity.Email) == actor {
					return true
				}
			}
			if strings.ToLower(ActorFor(identity)) == actor {
				return true
			}
		}
		return false
	}

	s.mu.Lock()
	revoked := 0
	for hash, tok := range s.accessTokens {
		if matches(tok.ClientID, tok.Identity) {
			delete(s.accessTokens, hash)
			revoked++
		}
	}
	for hash, rt := range s.refreshTokens {
		if matches(rt.ClientID, rt.Identity) {
			delete(s.refreshTokens, hash)
			revoked++
		}
	}
	if revoked > 0 {
		s.saveLocked()
		logger.Log(logger.LevelInfo, "oauth_sessions_revoked", map[string]any{
			"revokedCredentials": revoked,
			"actor":              filter.Actor,
			"clientId":           filter.ClientID,
			"all":                filter.All,
		})
	}
	s.mu.Unlock()
	return revoked
}
