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

func TestCodeExpiryAndReplayWindow(t *testing.T) {
	logs := captureSafeLogs(t)
	p := newPrototype(t)
	expire := func() {
		result := p.db.Exec("UPDATE oidc_auth_requests SET code_expires_at = now() - interval '1 second'")
		require.NoError(t, result.Error)
		require.EqualValues(t, 1, result.RowsAffected)
	}
	code, _, v := p.signIn(t)
	// Cross the first-redemption deadline after the claim, before finalization.
	w := p.withProbe(t, &exchangeProbe{onSign: expire}).exchange(code, v, "app", "secret", appCallback)
	id, refresh := accessID(t, p, w)
	require.NoError(t, p.db.Exec("UPDATE oidc_sign_ins SET created_at = now() - interval '2 minutes'").Error)

	unused, _, verifier := p.signIn(t)
	expire()
	logs.Reset()
	w = p.exchange(unused, verifier, "app", "secret", appCallback)
	require.Equal(t, 400, w.Code)
	require.Contains(t, w.Body.String(), "invalid_grant")
	require.NotContains(t, logs.String(), "code_replay")
	require.JSONEq(t, `{"revoked":false}`, checkStatus(p.internalRouter(), "internal-secret", "app", "secret", tokenBody(id)).Body.String())

	w = p.exchange(code, v, "app", "secret", appCallback)
	require.Equal(t, 400, w.Code)
	requireFailureCategory(t, logs, "code_replay", id, code, refresh, v)
	require.JSONEq(t, `{"revoked":true}`, checkStatus(p.internalRouter(), "internal-secret", "app", "secret", tokenBody(id)).Body.String())
	require.Equal(t, 400, p.refresh(refresh, "app", "secret").Code)

	require.NoError(t, p.db.Exec("UPDATE oidc_sign_ins SET retain_until = now()").Error)
	logs.Reset()
	require.Equal(t, 400, p.exchange(code, v, "app", "secret", appCallback).Code)
	require.NotContains(t, logs.String(), "code_replay")
}

func TestReplayDuringSigningSuppressesBothResponses(t *testing.T) {
	logs := captureSafeLogs(t)
	p := newPrototype(t)
	code, _, v := p.signIn(t)
	logs.Reset()
	probe := &exchangeProbe{onSign: func() {
		w := p.exchange(code, v, "app", "secret", appCallback)
		require.Equal(t, 400, w.Code)
		require.JSONEq(t, `{"error":"invalid_grant"}`, w.Body.String())
		require.NotContains(t, logs.String(), "code_replay", "only a pending marker has committed")
	}}
	w := p.withProbe(t, probe).exchange(code, v, "app", "secret", appCallback)
	require.Equal(t, 400, w.Code)
	require.JSONEq(t, `{"error":"invalid_grant"}`, w.Body.String())
	requireFailureCategory(t, logs, "code_replay", code, v, probe.refresh, probe.jti)
}

func TestInvalidFirstExchangeNeverStagesASignIn(t *testing.T) {
	p := newPrototype(t)
	for _, tc := range []struct{ client, secret, verifierSuffix, redirect string }{
		{"app", "wrong", "", appCallback},
		{"other", "other-secret", "", appCallback},
		{"app", "secret", "x", appCallback},
		{"app", "secret", "", appCallback + "/"},
	} {
		code, _, v := p.signIn(t)
		w := p.exchange(code, v+tc.verifierSuffix, tc.client, tc.secret, tc.redirect)
		require.Contains(t, []int{400, 401}, w.Code)
		require.Equal(t, 400, p.exchange(code, v, "app", "secret", appCallback).Code)
	}
	var count int64
	require.NoError(t, p.db.Table("oidc_sign_ins").Count(&count).Error)
	require.Zero(t, count)
}

func TestCodeClaimsFailureReturnsServiceUnavailable(t *testing.T) {
	logs := captureSafeLogs(t)
	p := newPrototype(t)
	code, _, v := p.signIn(t)
	require.NoError(t, p.db.Exec("ALTER TABLE user_roles RENAME TO unavailable").Error)
	w := p.exchange(code, v, "app", "secret", appCallback)
	assertSafeTokenServerError(t, w, 503, code)
	requireFailureCategory(t, logs, "token_store_failed", code, v, "user_roles")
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
	logs := captureSafeLogs(t)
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
	require.NotContains(t, logs.String(), "code_replay")
	require.JSONEq(t, `{"revoked":false}`, w.Body.String())
	_, next := accessID(t, p, p.refresh(refresh, "app", "secret"))
	require.NoError(t, p.db.Exec("DROP TRIGGER fail_revocation ON oidc_sign_ins").Error)
	require.Equal(t, 400, exchange().Code)
	require.Equal(t, 400, p.refresh(next, "app", "secret").Code)
}
