package handlers

import (
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConcurrentCodeExchange(t *testing.T) {
	p := newPrototype(t)
	code, _, v := p.signIn(t)
	responses := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { responses <- p.exchange(code, v, "app", "secret", appCallback) }()
	}
	successes := 0
	for range 2 {
		w := <-responses
		if w.Code == 200 {
			successes++
			continue
		}
		require.Equal(t, 400, w.Code)
		require.JSONEq(t, `{"error":"invalid_grant"}`, w.Body.String())
	}
	require.LessOrEqual(t, successes, 1)
	var revoked int
	require.NoError(t, p.db.Raw(`SELECT count(*) FROM oidc_sign_ins g
		JOIN oidc_refresh_families f ON g.id=f.sign_in_id
		WHERE g.state='issued' AND g.revoked_at IS NOT NULL AND f.revoked_at IS NOT NULL`).Scan(&revoked).Error)
	require.Equal(t, 1, revoked)
}

func TestExchangeStorageFailures(t *testing.T) {
	for _, tc := range []struct{ name, table, condition string }{
		{"grant", "oidc_sign_ins", "false"},
		{"family", "oidc_refresh_families", "false"},
		{"access", "oidc_access_tokens", "false"},
		{"finalization", "oidc_sign_ins", "state='issuing'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPrototype(t)
			code, _, v := p.signIn(t)
			require.NoError(t, p.db.Exec("ALTER TABLE "+tc.table+" ADD CONSTRAINT private_failure CHECK ("+tc.condition+")").Error)
			w := p.exchange(code, v, "app", "secret", appCallback)
			assertSafeTokenServerError(t, w, 503, code)
			var n int
			require.NoError(t, p.db.Raw("SELECT count(*) FROM oidc_sign_ins WHERE state='issued'").Scan(&n).Error)
			require.Zero(t, n)
			for _, table := range []string{"oidc_sign_ins", "oidc_refresh_families", "oidc_refresh_tokens", "oidc_access_tokens"} {
				require.NoError(t, p.db.Table(table).Select("count(*)").Scan(&n).Error)
				if tc.name == "finalization" {
					require.Equal(t, 1, n)
				} else {
					require.Zero(t, n)
				}
			}
		})
	}
}

func TestCodeStorageFailureAndRevocationCommit(t *testing.T) {
	p := newPrototype(t)
	code, _, v := p.signIn(t)
	exchange := func() *httptest.ResponseRecorder { return p.exchange(code, v, "app", "secret", appCallback) }
	require.NoError(t, p.db.Exec("ALTER TABLE oidc_auth_requests RENAME TO private_table").Error)
	assertSafeTokenServerError(t, exchange(), 503, code)
	require.NoError(t, p.db.Exec("ALTER TABLE private_table RENAME TO oidc_auth_requests").Error)
	id, refresh := accessID(t, p, exchange())
	// Raise the error at COMMIT, after both updates have succeeded.
	require.NoError(t, p.db.Exec(`CREATE FUNCTION fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'private failure'; END $$`).Error)
	require.NoError(t, p.db.Exec(`CREATE CONSTRAINT TRIGGER fail_revocation AFTER UPDATE ON oidc_sign_ins
		DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.revoked_at IS NOT NULL)
		EXECUTE FUNCTION fail_commit()`).Error)
	assertSafeTokenServerError(t, exchange(), 503, code)
	w := checkStatus(p.internalRouter(), "internal-secret", "app", "secret", tokenBody(id))
	require.JSONEq(t, `{"revoked":false}`, w.Body.String())
	_, next := accessID(t, p, p.refresh(refresh, "app", "secret"))
	require.NoError(t, p.db.Exec("DROP TRIGGER fail_revocation ON oidc_sign_ins").Error)
	require.Equal(t, 400, exchange().Code)
	require.Equal(t, 400, p.refresh(next, "app", "secret").Code)
}
