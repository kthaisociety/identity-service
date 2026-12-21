// Package userimport performs one-time imports of existing KTHAIS website users
// and roles into identity-service, preserving their UUIDs for first-login linking.
package userimport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// ErrConflict reports that an imported user's ID, email, or role set conflicts
// with an existing user in Postgres.
var ErrConflict = errors.New("import conflict: user ID, email, or roles conflict with an existing user")

// Record is one exported website user to import into identity-service.
type Record struct {
	ID    string   `json:"id"`
	Email string   `json:"email"`
	Roles []string `json:"roles"`
}

// Options controls import execution.
type Options struct {
	DryRun bool
}

// Summary reports the counts produced by Run (or that would be produced in DryRun).
type Summary struct {
	Imported   int
	Existing   int
	RolesAdded int
}

// Decode parses and validates a JSON array of exported website users.
func Decode(r io.Reader) ([]Record, error) {
	var raw []Record
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("input must be a single JSON array of user records")
	}
	return normalizeRecords(raw)
}

// Run imports records inside a single Postgres transaction, preserving UUIDs
// and leaving google_sub NULL so users link once on first Google sign-in.
// Any email/UUID conflict rolls back the entire transaction.
func Run(ctx context.Context, db *gorm.DB, records []Record, opts Options) (Summary, error) {
	normalized, err := normalizeRecords(records)
	if err != nil {
		return Summary{}, err
	}

	tx := db.WithContext(ctx).Begin()
	if tx.Error != nil {
		return Summary{}, tx.Error
	}
	defer tx.Rollback()

	var summary Summary
	for i, rec := range normalized {
		var existing []struct {
			ID    string
			Email string
		}
		if err := tx.Raw("SELECT id::text AS id, email FROM users WHERE id = ? OR email = ?", rec.ID, rec.Email).Scan(&existing).Error; err != nil {
			return Summary{}, fmt.Errorf("record %d: checking existing user: %w", i, err)
		}
		switch len(existing) {
		case 0:
			if err := tx.Exec("INSERT INTO users (id, email) VALUES (?, ?)", rec.ID, rec.Email).Error; err != nil {
				return Summary{}, fmt.Errorf("record %d: inserting user: %w", i, err)
			}
			for _, role := range rec.Roles {
				if err := tx.Exec("INSERT INTO user_roles (user_id, role) VALUES (?, ?)", rec.ID, role).Error; err != nil {
					return Summary{}, fmt.Errorf("record %d: inserting role: %w", i, err)
				}
			}
			summary.Imported++
			summary.RolesAdded += len(rec.Roles)
		case 1:
			if existing[0].ID != rec.ID || existing[0].Email != rec.Email {
				return Summary{}, fmt.Errorf("record %d: %w", i, ErrConflict)
			}
			var existingRoles []string
			if err := tx.Raw("SELECT role FROM user_roles WHERE user_id = ? ORDER BY role", rec.ID).Scan(&existingRoles).Error; err != nil {
				return Summary{}, fmt.Errorf("record %d: checking existing roles: %w", i, err)
			}
			if !slices.Equal(existingRoles, rec.Roles) {
				return Summary{}, fmt.Errorf("record %d: %w", i, ErrConflict)
			}
			summary.Existing++
		default:
			return Summary{}, fmt.Errorf("record %d: %w", i, ErrConflict)
		}
	}

	if opts.DryRun {
		return summary, nil
	}
	if err := tx.Commit().Error; err != nil {
		return Summary{}, err
	}
	return summary, nil
}

func normalizeRecords(raw []Record) ([]Record, error) {
	if len(raw) == 0 {
		return nil, errors.New("input must contain at least one user")
	}
	seenIDs := make(map[string]bool, len(raw))
	seenEmails := make(map[string]bool, len(raw))
	out := make([]Record, 0, len(raw))
	for i, rec := range raw {
		parsed, err := uuid.Parse(rec.ID)
		if err != nil || parsed == uuid.Nil {
			return nil, fmt.Errorf("record %d: invalid user UUID", i)
		}
		id := parsed.String()
		email := strings.ToLower(strings.TrimSpace(rec.Email))
		local, domain, ok := strings.Cut(email, "@")
		if !ok || local == "" || domain == "" || strings.Contains(domain, "@") ||
			strings.IndexFunc(email, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return nil, fmt.Errorf("record %d: invalid email", i)
		}
		if seenIDs[id] {
			return nil, fmt.Errorf("record %d: duplicate user UUID in input", i)
		}
		if seenEmails[email] {
			return nil, fmt.Errorf("record %d: duplicate email in input", i)
		}
		seenIDs[id] = true
		seenEmails[email] = true

		if len(rec.Roles) == 0 {
			return nil, fmt.Errorf("record %d: at least one role is required", i)
		}
		roles := make([]string, 0, len(rec.Roles))
		for _, role := range rec.Roles {
			switch role {
			case "user", "member", "admin":
			default:
				return nil, fmt.Errorf("record %d: invalid role", i)
			}
			if !slices.Contains(roles, role) {
				roles = append(roles, role)
			}
		}
		slices.Sort(roles)
		out = append(out, Record{ID: id, Email: email, Roles: roles})
	}
	return out, nil
}
