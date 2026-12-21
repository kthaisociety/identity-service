package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/kthaisociety/identity-service/internal/database/databasetest"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
)

func TestCLIDryRunFailsOnEmptyDatabaseWithoutMigrating(t *testing.T) {
	db := databasetest.OpenEmpty(t)
	dsn := db.Dialector.(*postgres.Dialector).DSN
	input := `[{"id":"` + uuid.NewString() + `","email":"teo@kthais.com","roles":["user"]}]`

	var out bytes.Buffer
	err := run(t.Context(), []string{"--dry-run", "-"}, strings.NewReader(input), &out, dsn)
	require.Error(t, err)
	require.ErrorContains(t, err, "checking existing user")
	require.ErrorContains(t, err, "42P01")
	require.Empty(t, out.String())

	var tables int64
	require.NoError(t, db.Raw("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'").Scan(&tables).Error)
	require.Zero(t, tables)
}
