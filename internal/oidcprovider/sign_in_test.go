package oidcprovider

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/kthaisociety/identity-service/internal/database/databasetest"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

func claimCode(t *testing.T, s *Store) (op.AuthRequest, string) {
	t.Helper()
	ctx := WithBrowserBinding(t.Context(), mustBrowserBinding(t))
	userID, err := s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
	require.NoError(t, err)
	a, err := s.CreateAuthRequest(ctx, &oidc.AuthRequest{
		ClientID: "app", RedirectURI: "http://127.0.0.1:8012/callback",
		CodeChallenge: "challenge", CodeChallengeMethod: oidc.CodeChallengeMethodS256,
		ResponseType: oidc.ResponseTypeCode, Scopes: []string{"openid", "offline_access"},
	}, "")
	require.NoError(t, err)
	require.NoError(t, s.CompleteSessionLogin(ctx, a.GetID(), userID, time.Now().UTC()))
	code := uuid.NewString()
	require.NoError(t, s.SaveAuthCode(ctx, a.GetID(), code))
	request, err := s.AuthRequestByCode(ctx, code)
	require.NoError(t, err)
	return request, code
}

func TestReplayAcrossFinalization(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	for _, when := range []string{"before staging", "while signing", "after signing"} {
		t.Run(when, func(t *testing.T) {
			winner, code := claimCode(t, s)
			duplicate, err := s.AuthRequestByCode(ctx, code)
			require.NoError(t, err)
			replay := func() {
				_, _, _, err := s.CreateAccessAndRefreshTokens(ctx, duplicate, "")
				require.ErrorIs(t, err, oidc.ErrInvalidGrant())
			}
			if when == "before staging" {
				replay()
			}
			id, refresh, _, err := s.CreateAccessAndRefreshTokens(ctx, winner, "")
			require.NoError(t, err)
			_, err = s.TokenRequestByRefreshToken(ctx, refresh)
			require.ErrorIs(t, err, op.ErrInvalidRefreshToken)
			_, err = s.AccessTokenRevoked(ctx, "app", id)
			require.ErrorIs(t, err, ErrAccessTokenUnknown)
			if when == "while signing" {
				replay()
			}
			err = s.DeleteAuthRequest(ctx, winner.GetID())
			if when == "after signing" {
				require.NoError(t, err)
				replay()
			} else {
				require.ErrorIs(t, err, oidc.ErrInvalidGrant())
			}
			revoked, err := s.AccessTokenRevoked(ctx, "app", id)
			require.NoError(t, err)
			require.True(t, revoked)
			_, err = s.TokenRequestByRefreshToken(ctx, refresh)
			require.ErrorIs(t, err, op.ErrInvalidRefreshToken)
		})
	}
}

func TestConcurrentCodeReplayRefreshAndLogout(t *testing.T) {
	s := testStore(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	a, code := claimCode(t, s)
	first, refresh, _, err := s.CreateAccessAndRefreshTokens(ctx, a, "")
	require.NoError(t, err)
	require.NoError(t, s.DeleteAuthRequest(ctx, a.GetID()))
	cookie, err := s.CreateSession(ctx, a.GetSubject(), a.GetAuthTime())
	require.NoError(t, err)
	r, err := s.TokenRequestByRefreshToken(ctx, refresh)
	require.NoError(t, err)
	replay, err := s.AuthRequestByCode(ctx, code)
	require.NoError(t, err)

	var wg sync.WaitGroup
	var replayErr, refreshErr, logoutErr, statusErr error
	var second, next string
	wg.Go(func() { _, _, _, replayErr = s.CreateAccessAndRefreshTokens(ctx, replay, "") })
	wg.Go(func() { second, next, _, refreshErr = s.CreateAccessAndRefreshTokens(ctx, r, refresh) })
	wg.Go(func() { logoutErr = s.TerminateBrowserSession(ctx, cookie, a.GetSubject(), "app") })
	wg.Go(func() { _, statusErr = s.AccessTokenRevoked(ctx, "app", first) })
	wg.Wait()
	require.ErrorIs(t, replayErr, oidc.ErrInvalidGrant())
	require.NoError(t, logoutErr)
	require.NoError(t, statusErr)
	ids := []string{first}
	if refreshErr == nil {
		ids = append(ids, second)
		_, err = s.TokenRequestByRefreshToken(ctx, next)
		require.ErrorIs(t, err, op.ErrInvalidRefreshToken)
	} else {
		require.ErrorIs(t, refreshErr, op.ErrInvalidRefreshToken)
	}
	for _, id := range ids {
		revoked, err := s.AccessTokenRevoked(ctx, "app", id)
		require.NoError(t, err)
		require.True(t, revoked)
	}
}

func TestSignInRetentionAndCleanup(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	// An abandoned signing attempt must not take an in-flight one with it.
	abandoned, _ := claimCode(t, s)
	_, failed, _, err := s.CreateAccessAndRefreshTokens(ctx, abandoned, "")
	require.NoError(t, err)
	require.NoError(t, s.db.Exec("UPDATE oidc_sign_ins SET created_at=now()-interval '6 minutes'").Error)
	live, _ := claimCode(t, s)
	id, refresh, _, err := s.CreateAccessAndRefreshTokens(ctx, live, "")
	require.NoError(t, err)
	require.NoError(t, s.CleanupSignIns(ctx))
	var n int64
	require.NoError(t, s.db.Model(&refreshToken{}).Where("token_hash=?", hash(failed)).Count(&n).Error)
	require.Zero(t, n)
	require.NoError(t, s.DeleteAuthRequest(ctx, live.GetID()))
	_, err = s.TokenRequestByRefreshToken(ctx, refresh)
	require.NoError(t, err)
	revoked, err := s.AccessTokenRevoked(ctx, "app", id)
	require.NoError(t, err)
	require.False(t, revoked)

	single, _ := claimCode(t, s)
	_, _, err = s.CreateAccessToken(ctx, single)
	require.NoError(t, err)
	require.NoError(t, s.DeleteAuthRequest(ctx, single.GetID()))
	require.NoError(t, s.db.Raw(`SELECT count(*) FROM oidc_sign_ins
 WHERE retain_until=greatest(access_expires_at,refresh_expires_at)+interval '24 hours'`).Scan(&n).Error)
	require.EqualValues(t, 2, n)
	require.NoError(t, s.db.Exec("UPDATE oidc_access_tokens SET expires_at=now()").Error)
	require.NoError(t, s.db.Exec("UPDATE oidc_refresh_families SET expires_at=now()").Error)
	require.NoError(t, s.db.Exec("UPDATE oidc_sign_ins SET retain_until=now()+interval '1 minute'").Error)
	require.NoError(t, s.CleanupSignIns(ctx))
	require.NoError(t, s.db.Table("oidc_access_tokens").Count(&n).Error)
	require.Zero(t, n)
	require.NoError(t, s.db.Table("oidc_sign_ins").Count(&n).Error)
	require.EqualValues(t, 2, n)
	require.NoError(t, s.db.Exec("UPDATE oidc_sign_ins SET retain_until=now()").Error)
	for range 2 {
		require.NoError(t, s.CleanupSignIns(ctx))
	}
	for _, table := range []string{"oidc_sign_ins", "oidc_refresh_families", "oidc_refresh_tokens", "oidc_auth_requests"} {
		require.NoError(t, s.db.Table(table).Count(&n).Error)
		require.Zero(t, n, table)
	}
}

func TestStatusCache(t *testing.T) {
	ctx := t.Context()
	db := databasetest.Open(t)
	cfg := testStoreConfig(t)
	cfg.RedisURL = "invalid://user:private-password@cache.example"
	_, _, err := NewStore(db, cfg)
	require.EqualError(t, err, "invalid REDIS_URL")
	server := miniredis.RunT(t)
	cfg.RedisURL = "redis://" + server.Addr()
	s, _, err := NewStore(db, cfg)
	require.NoError(t, err)
	t.Cleanup(s.Close)
	active := func(id string) {
		t.Helper()
		revoked, err := s.AccessTokenRevoked(ctx, "app", id)
		require.NoError(t, err)
		require.False(t, revoked)
	}
	issue := func() (string, string) {
		a, code := claimCode(t, s)
		id, _, _, err := s.CreateAccessAndRefreshTokens(ctx, a, "")
		require.NoError(t, err)
		require.NoError(t, s.DeleteAuthRequest(ctx, a.GetID()))
		active(id)
		return id, code
	}
	replay := func(ctx context.Context, code string) {
		a, err := s.AuthRequestByCode(ctx, code)
		require.NoError(t, err)
		_, _, _, err = s.CreateAccessAndRefreshTokens(ctx, a, "")
		require.ErrorIs(t, err, oidc.ErrInvalidGrant())
	}
	id, code := issue()
	_, err = s.AccessTokenRevoked(ctx, "other", id)
	require.ErrorIs(t, err, ErrAccessTokenUnknown)
	// Hold a positive fill until after revocation and cancel the exchange
	// exactly at its commit notification. The marker must win either way.
	keys := server.Keys()
	require.Len(t, keys, 1)
	fill, err := server.Get(keys[0])
	require.NoError(t, err)
	server.Del(keys[0])
	request, cancel := context.WithCancel(ctx)
	defer cancel()
	replay(WithReplayHook(request, func(string) { cancel() }), code)
	require.ErrorIs(t, request.Err(), context.Canceled)
	require.NoError(t, server.Set(keys[0], fill))

	// A short-lived token caps the TTL. A delayed cache write must also
	// respect its absolute deadline, even when Redis still has the key.
	short, _ := issue()
	key := "identity:access:" + hash("app\x00"+short)
	server.Del(key)
	require.NoError(t, db.Exec("UPDATE oidc_access_tokens SET expires_at = now() + interval '5 seconds' WHERE jti = ?", short).Error)
	active(short)
	require.Positive(t, server.TTL(key))
	require.LessOrEqual(t, server.TTL(key), 5*time.Second)
	expired, err := json.Marshal(cachedAccess{SignInID: uuid.NewString(), Until: time.Now().Add(-time.Second)})
	require.NoError(t, err)
	require.NoError(t, server.Set(key, string(expired)))

	stale, duplicate := issue()
	// Simulate a process losing Redis at commit. A read at second nine
	// must not extend the earlier positive answer.
	cache := s.cache
	s.cache = nil
	replay(ctx, duplicate)
	s.cache = cache
	require.NoError(t, s.db.Exec("ALTER TABLE oidc_access_tokens RENAME TO unavailable").Error)
	_, err = s.AccessTokenRevoked(ctx, "app", short)
	require.Error(t, err, "an expired cached decision cannot cover an outage")
	revoked, err := s.AccessTokenRevoked(ctx, "app", id)
	require.NoError(t, err)
	require.True(t, revoked)
	server.FastForward(9 * time.Second)
	active(stale)
	server.FastForward(time.Second)
	_, err = s.AccessTokenRevoked(ctx, "app", stale)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrAccessTokenUnknown)
	require.NoError(t, s.db.Exec("ALTER TABLE unavailable RENAME TO oidc_access_tokens").Error)
	server.Close()
	revoked, err = s.AccessTokenRevoked(ctx, "app", stale)
	require.NoError(t, err)
	require.True(t, revoked)
}
