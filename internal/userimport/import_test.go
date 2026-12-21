package userimport

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/kthaisociety/identity-service/internal/database/databasetest"
	"github.com/stretchr/testify/require"
)

func TestImportPreservesUUIDsRolesAndNullSubject(t *testing.T) {
	db := databasetest.Open(t)
	id1 := uuid.NewString()
	id2 := uuid.NewString()

	records, err := Decode(strings.NewReader(`[
		{"id":"` + strings.ToUpper(id1) + `","email":"  TEO@KTHAIS.COM ","roles":["user","admin","admin"]},
		{"id":"` + id2 + `","email":"sam@kthais.com","roles":["member"]}
	]`))
	require.NoError(t, err)

	summary, err := Run(t.Context(), db, records, Options{})
	require.NoError(t, err)
	require.Equal(t, Summary{Imported: 2, Existing: 0, RolesAdded: 3}, summary)

	var rows []struct {
		ID        string
		Email     string
		GoogleSub *string
	}
	require.NoError(t, db.Raw("SELECT id::text AS id, email, google_sub FROM users ORDER BY email").Scan(&rows).Error)
	require.Len(t, rows, 2)
	require.Equal(t, id2, rows[0].ID)
	require.Equal(t, "sam@kthais.com", rows[0].Email)
	require.Nil(t, rows[0].GoogleSub)
	require.Equal(t, id1, rows[1].ID)
	require.Equal(t, "teo@kthais.com", rows[1].Email)
	require.Nil(t, rows[1].GoogleSub)

	var roles1, roles2 []string
	require.NoError(t, db.Raw("SELECT role FROM user_roles WHERE user_id = ? ORDER BY role", id1).Scan(&roles1).Error)
	require.NoError(t, db.Raw("SELECT role FROM user_roles WHERE user_id = ? ORDER BY role", id2).Scan(&roles2).Error)
	require.Equal(t, []string{"admin", "user"}, roles1)
	require.Equal(t, []string{"member"}, roles2)
}

func TestImportStopsAndRollsBackOnEmailWithDifferentUUID(t *testing.T) {
	db := databasetest.Open(t)
	existingID := uuid.NewString()
	require.NoError(t, db.Exec("INSERT INTO users (id, email, google_sub) VALUES (?, ?, ?)", existingID, "taken@kthais.com", "google-existing").Error)

	records := []Record{
		{ID: uuid.NewString(), Email: "first@kthais.com", Roles: []string{"user"}},
		{ID: uuid.NewString(), Email: "second@kthais.com", Roles: []string{"member"}},
		{ID: uuid.NewString(), Email: "TAKEN@KTHAIS.COM", Roles: []string{"admin"}},
	}
	_, err := Run(t.Context(), db, records, Options{})
	require.ErrorIs(t, err, ErrConflict)
	require.NotContains(t, err.Error(), "taken@kthais.com")

	var count int64
	require.NoError(t, db.Table("users").Count(&count).Error)
	require.EqualValues(t, 1, count)
	var roleCount int64
	require.NoError(t, db.Table("user_roles").Count(&roleCount).Error)
	require.Zero(t, roleCount)
	var savedID string
	require.NoError(t, db.Raw("SELECT id::text FROM users WHERE email = ?", "taken@kthais.com").Scan(&savedID).Error)
	require.Equal(t, existingID, savedID)
}

func TestImportStopsAndRollsBackOnUUIDWithDifferentEmail(t *testing.T) {
	db := databasetest.Open(t)
	existingID := uuid.NewString()
	require.NoError(t, db.Exec("INSERT INTO users (id, email) VALUES (?, ?)", existingID, "original@kthais.com").Error)

	records := []Record{
		{ID: uuid.NewString(), Email: "other@kthais.com", Roles: []string{"user"}},
		{ID: existingID, Email: "different@kthais.com", Roles: []string{"admin"}},
	}
	_, err := Run(t.Context(), db, records, Options{})
	require.ErrorIs(t, err, ErrConflict)

	var count int64
	require.NoError(t, db.Table("users").Count(&count).Error)
	require.EqualValues(t, 1, count)
	var roleCount int64
	require.NoError(t, db.Table("user_roles").Count(&roleCount).Error)
	require.Zero(t, roleCount)
	var savedEmail string
	require.NoError(t, db.Raw("SELECT email FROM users WHERE id = ?", existingID).Scan(&savedEmail).Error)
	require.Equal(t, "original@kthais.com", savedEmail)
}

func TestImportStopsAndRollsBackOnSplitConflict(t *testing.T) {
	db := databasetest.Open(t)
	idA := uuid.NewString()
	idB := uuid.NewString()
	require.NoError(t, db.Exec("INSERT INTO users (id, email) VALUES (?, ?), (?, ?)", idA, "a@kthais.com", idB, "b@kthais.com").Error)

	records := []Record{
		{ID: uuid.NewString(), Email: "new@kthais.com", Roles: []string{"user"}},
		{ID: idA, Email: "b@kthais.com", Roles: []string{"admin"}},
	}
	_, err := Run(t.Context(), db, records, Options{})
	require.ErrorIs(t, err, ErrConflict)

	var count int64
	require.NoError(t, db.Table("users").Count(&count).Error)
	require.EqualValues(t, 2, count)
	var roleCount int64
	require.NoError(t, db.Table("user_roles").Count(&roleCount).Error)
	require.Zero(t, roleCount)
}

func TestImportIsIdempotentAndPreservesLinkedGoogleSub(t *testing.T) {
	db := databasetest.Open(t)
	id := uuid.NewString()
	first := []Record{{ID: id, Email: "teo@kthais.com", Roles: []string{"member", "user"}}}
	summary, err := Run(t.Context(), db, first, Options{})
	require.NoError(t, err)
	require.Equal(t, Summary{Imported: 1, Existing: 0, RolesAdded: 2}, summary)

	require.NoError(t, db.Exec("UPDATE users SET google_sub = ? WHERE id = ?", "google-1", id).Error)

	// Re-importing the exact same user with unsorted and duplicate roles
	// succeeds without altering google_sub or roles.
	second := []Record{{ID: id, Email: "TEO@KTHAIS.COM", Roles: []string{"user", "member", "user"}}}
	summary, err = Run(t.Context(), db, second, Options{})
	require.NoError(t, err)
	require.Equal(t, Summary{Imported: 0, Existing: 1, RolesAdded: 0}, summary)

	var subject string
	require.NoError(t, db.Raw("SELECT google_sub FROM users WHERE id = ?", id).Scan(&subject).Error)
	require.Equal(t, "google-1", subject)
	var roles []string
	require.NoError(t, db.Raw("SELECT role FROM user_roles WHERE user_id = ? ORDER BY role", id).Scan(&roles).Error)
	require.Equal(t, []string{"member", "user"}, roles)
}

func TestImportStopsAndRollsBackOnConflictingRoles(t *testing.T) {
	for _, tc := range []struct {
		name          string
		existingRoles []string
		importRoles   []string
	}{
		{"demoted admin", []string{"user", "admin"}, []string{"user"}},
		{"extra role", []string{"user"}, []string{"user", "admin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := databasetest.Open(t)
			id := uuid.NewString()
			_, err := Run(t.Context(), db, []Record{{ID: id, Email: "teo@kthais.com", Roles: tc.existingRoles}}, Options{})
			require.NoError(t, err)

			batch := []Record{
				{ID: uuid.NewString(), Email: "new@kthais.com", Roles: []string{"user"}},
				{ID: id, Email: "teo@kthais.com", Roles: tc.importRoles},
			}
			_, err = Run(t.Context(), db, batch, Options{})
			require.ErrorIs(t, err, ErrConflict)

			var count int64
			require.NoError(t, db.Table("users").Count(&count).Error)
			require.EqualValues(t, 1, count)
			var totalRoles int64
			require.NoError(t, db.Table("user_roles").Count(&totalRoles).Error)
			require.EqualValues(t, len(tc.existingRoles), totalRoles)
			var roles []string
			require.NoError(t, db.Raw("SELECT role FROM user_roles WHERE user_id = ? ORDER BY role", id).Scan(&roles).Error)
			require.ElementsMatch(t, tc.existingRoles, roles)
		})
	}
}

func TestImportDryRunValidatesWithoutPersisting(t *testing.T) {
	db := databasetest.Open(t)
	id := uuid.NewString()
	records := []Record{{ID: id, Email: "teo@kthais.com", Roles: []string{"user", "admin"}}}

	summary, err := Run(t.Context(), db, records, Options{DryRun: true})
	require.NoError(t, err)
	require.Equal(t, Summary{Imported: 1, Existing: 0, RolesAdded: 2}, summary)

	var count int64
	require.NoError(t, db.Table("users").Count(&count).Error)
	require.Zero(t, count)
	var roleCount int64
	require.NoError(t, db.Table("user_roles").Count(&roleCount).Error)
	require.Zero(t, roleCount)

	// Dry run still catches real database conflicts.
	require.NoError(t, db.Exec("INSERT INTO users (id, email) VALUES (?, ?)", uuid.NewString(), "teo@kthais.com").Error)
	_, err = Run(t.Context(), db, records, Options{DryRun: true})
	require.ErrorIs(t, err, ErrConflict)
}

func TestDecodeRejectsInvalidInput(t *testing.T) {
	id1 := uuid.NewString()
	id2 := uuid.NewString()
	for _, tc := range []struct {
		name string
		body string
	}{
		{"empty array", `[]`},
		{"unknown field", `[{"id":"` + id1 + `","email":"a@kthais.com","roles":["user"],"extra":true}]`},
		{"trailing JSON", `[{"id":"` + id1 + `","email":"a@kthais.com","roles":["user"]}]{}`},
		{"malformed UUID", `[{"id":"not-a-uuid","email":"a@kthais.com","roles":["user"]}]`},
		{"nil UUID", `[{"id":"00000000-0000-0000-0000-000000000000","email":"a@kthais.com","roles":["user"]}]`},
		{"empty email", `[{"id":"` + id1 + `","email":"   ","roles":["user"]}]`},
		{"email missing at", `[{"id":"` + id1 + `","email":"hello","roles":["user"]}]`},
		{"email missing local", `[{"id":"` + id1 + `","email":"@kthais.com","roles":["user"]}]`},
		{"email missing domain", `[{"id":"` + id1 + `","email":"teo@","roles":["user"]}]`},
		{"email multiple at", `[{"id":"` + id1 + `","email":"a@b@kthais.com","roles":["user"]}]`},
		{"whitespace in email", `[{"id":"` + id1 + `","email":"a b@kthais.com","roles":["user"]}]`},
		{"control char in email", `[{"id":"` + id1 + `","email":"a\u001fb@kthais.com","roles":["user"]}]`},
		{"duplicate UUID", `[{"id":"` + id1 + `","email":"a@kthais.com","roles":["user"]},{"id":"` + id1 + `","email":"b@kthais.com","roles":["user"]}]`},
		{"duplicate email", `[{"id":"` + id1 + `","email":"a@kthais.com","roles":["user"]},{"id":"` + id2 + `","email":"A@KTHAIS.COM","roles":["user"]}]`},
		{"empty roles", `[{"id":"` + id1 + `","email":"a@kthais.com","roles":[]}]`},
		{"uppercase role", `[{"id":"` + id1 + `","email":"a@kthais.com","roles":["ADMIN"]}]`},
		{"padded role", `[{"id":"` + id1 + `","email":"a@kthais.com","roles":[" admin "]}]`},
		{"unknown role", `[{"id":"` + id1 + `","email":"a@kthais.com","roles":["superadmin"]}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Decode(strings.NewReader(tc.body))
			require.Error(t, err)
		})
	}
}
