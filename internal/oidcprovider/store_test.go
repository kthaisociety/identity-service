package oidcprovider

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kthaisociety/identity-service/internal/config"
	"github.com/kthaisociety/identity-service/internal/database/databasetest"
	"github.com/kthaisociety/identity-service/internal/userimport"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"gorm.io/gorm"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	store, _, err := NewStore(databasetest.Open(t), testStoreConfig(t))
	require.NoError(t, err)
	return store
}

func testStoreConfig(t *testing.T) *config.Config {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustPKCS8(t, key)})
	return &config.Config{
		OAuthRateLimit:      60,
		SigningKeyPEMBase64: base64.StdEncoding.EncodeToString(pemKey),
		CryptoKeyBase64:     base64.StdEncoding.EncodeToString(make([]byte, 32)),
		Clients:             []config.Client{{ID: "app", Secret: "secret", RedirectURIs: []string{"http://127.0.0.1:8012/callback"}}},
	}
}

func mustPKCS8(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return der
}

func TestGoogleUsersUseStableSubjectAndRejectRelinking(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id, err := s.FindOrCreateGoogleUser(ctx, "google-1", "PERSON@EXAMPLE.COM")
	require.NoError(t, err)
	require.NotEmpty(t, id)
	again, err := s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
	require.NoError(t, err)
	require.Equal(t, id, again)
	var roles []userRole
	require.NoError(t, s.db.Find(&roles, "user_id = ?", id).Error)
	require.Equal(t, []userRole{{UserID: id, Role: "user"}}, roles)
	denied, err := s.FindOrCreateGoogleUser(ctx, "other-google-sub", "person@example.com")
	require.ErrorIs(t, err, ErrAccountLinkRequired)
	require.Empty(t, denied)

	updated, err := s.FindOrCreateGoogleUser(ctx, "google-1", "updated@example.com")
	require.NoError(t, err)
	require.Equal(t, id, updated)
	var saved user
	require.NoError(t, s.db.First(&saved, "id = ?", id).Error)
	require.Equal(t, "updated@example.com", saved.Email)
	require.Equal(t, "google-1", saved.GoogleSub)
}

func seedImportedUser(t *testing.T, s *Store, email string) string {
	t.Helper()
	id := uuid.NewString()
	require.NoError(t, s.db.Exec("INSERT INTO users (id, email) VALUES (?, ?)", id, email).Error)
	require.NoError(t, s.db.Create(&userRole{UserID: id, Role: "admin"}).Error)
	return id
}

func TestImportedUserLinksOnlyOnce(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	id := seedImportedUser(t, s, "person@example.com")
	other := seedImportedUser(t, s, "other@example.com")

	got, err := s.FindOrCreateGoogleUser(ctx, "google-1", "PERSON@EXAMPLE.COM")
	require.NoError(t, err)
	require.Equal(t, id, got)
	var linked user
	require.NoError(t, s.db.First(&linked, "id = ?", id).Error)
	require.Equal(t, "google-1", linked.GoogleSub)

	denied, err := s.FindOrCreateGoogleUser(ctx, "google-2", "person@example.com")
	require.ErrorIs(t, err, ErrAccountLinkRequired)
	require.Empty(t, denied)
	again, err := s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
	require.NoError(t, err)
	require.Equal(t, id, again)

	var users []user
	require.NoError(t, s.db.Find(&users).Error)
	require.Len(t, users, 2)
	require.NoError(t, s.db.First(&user{}, "id = ? AND google_sub IS NULL", other).Error)
	var roles []userRole
	require.NoError(t, s.db.Find(&roles, "user_id = ?", id).Error)
	require.Equal(t, []userRole{{UserID: id, Role: "admin"}}, roles)
}

func TestImportedUserRequiresNullSubject(t *testing.T) {
	s := testStore(t)
	id := seedImportedUser(t, s, "person@example.com")
	// A Go string's zero value cannot distinguish SQL NULL from an empty string.
	require.NoError(t, s.db.Exec("UPDATE users SET google_sub = '' WHERE id = ?", id).Error)
	got, err := s.FindOrCreateGoogleUser(t.Context(), "google-1", "person@example.com")
	require.ErrorIs(t, err, ErrAccountLinkRequired)
	require.Empty(t, got)
	require.NoError(t, s.db.First(&user{}, "id = ? AND google_sub = ''", id).Error)
}

func TestUserImportIntegratesWithGoogleSignIn(t *testing.T) {
	s := testStore(t)
	id := uuid.NewString()
	records, err := userimport.Decode(strings.NewReader(`[{"id":"` + id + `","email":"PERSON@EXAMPLE.COM","roles":["member","admin"]}]`))
	require.NoError(t, err)
	_, err = userimport.Run(t.Context(), s.db, records, userimport.Options{})
	require.NoError(t, err)

	got, err := s.FindOrCreateGoogleUser(t.Context(), "google-1", "person@example.com")
	require.NoError(t, err)
	require.Equal(t, id, got)

	_, err = s.FindOrCreateGoogleUser(t.Context(), "google-2", "person@example.com")
	require.ErrorIs(t, err, ErrAccountLinkRequired)

	var roles []string
	require.NoError(t, s.db.Raw("SELECT role FROM user_roles WHERE user_id = ? ORDER BY role", id).Scan(&roles).Error)
	require.Equal(t, []string{"admin", "member"}, roles)
}

func TestConcurrentImportedUserLink(t *testing.T) {
	for _, tc := range []struct{ name, secondSubject string }{
		{"same Google account", "google-1"},
		{"different Google accounts", "google-2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			const email = "person@example.com"
			id := seedImportedUser(t, s, email)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()

			// Hold both sign-ins immediately before they try to link the same row.
			var ready atomic.Int32
			start := make(chan struct{})
			require.NoError(t, s.db.Callback().Update().Before("gorm:update").Register("test:wait_for_link", func(tx *gorm.DB) {
				if tx.Statement.Table != "users" {
					return
				}
				if ready.Add(1) == 2 {
					close(start)
				}
				select {
				case <-start:
				case <-ctx.Done():
					tx.AddError(ctx.Err())
				}
			}))

			subjects := [2]string{"google-1", tc.secondSubject}
			var ids [2]string
			var errs [2]error
			var wg sync.WaitGroup
			for i, subject := range subjects {
				wg.Go(func() {
					ids[i], errs[i] = s.FindOrCreateGoogleUser(ctx, subject, email)
				})
			}
			wg.Wait()
			require.NoError(t, ctx.Err())
			require.EqualValues(t, 2, ready.Load())
			var saved user
			require.NoError(t, s.db.First(&saved, "id = ?", id).Error)
			require.Contains(t, subjects, saved.GoogleSub)
			for i, subject := range subjects {
				if subject == saved.GoogleSub {
					require.NoError(t, errs[i])
					require.Equal(t, id, ids[i])
				} else {
					require.ErrorIs(t, errs[i], ErrAccountLinkRequired)
					require.Empty(t, ids[i])
				}
			}
		})
	}
}

func TestConcurrentFirstGoogleSignIn(t *testing.T) {
	s := testStore(t)
	const attempts = 20
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	// Hold each transaction just before INSERT so all callers see a missing
	// user. Starting goroutines together alone could result in serial logins.
	var ready atomic.Int32
	start := make(chan struct{})
	require.NoError(t, s.db.Callback().Create().Before("gorm:create").Register("test:wait_for_sign_ins", func(tx *gorm.DB) {
		if tx.Statement.Table != "users" {
			return
		}
		if ready.Add(1) == attempts {
			close(start)
		}
		select {
		case <-start:
		case <-ctx.Done():
			tx.AddError(ctx.Err())
		}
	}))

	var ids [attempts]string
	var errs [attempts]error
	var wg sync.WaitGroup
	for i := range attempts {
		wg.Go(func() {
			ids[i], errs[i] = s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
		})
	}
	wg.Wait()
	require.EqualValues(t, attempts, ready.Load())

	var users []user
	require.NoError(t, s.db.Find(&users).Error)
	require.Len(t, users, 1)
	u := users[0]
	require.NoError(t, uuid.Validate(u.ID))
	require.Equal(t, "google-1", u.GoogleSub)
	require.Equal(t, "person@example.com", u.Email)
	for i := range attempts {
		require.NoError(t, errs[i])
		require.Equal(t, u.ID, ids[i])
	}
	var roles []userRole
	require.NoError(t, s.db.Find(&roles).Error)
	require.Equal(t, []userRole{{UserID: u.ID, Role: "user"}}, roles)
}

func TestAuthorizationCodeIsSingleUse(t *testing.T) {
	s := testStore(t)
	ctx := WithBrowserBinding(context.Background(), mustBrowserBinding(t))
	_, err := s.CreateAuthRequest(context.Background(), &oidc.AuthRequest{}, "")
	require.Error(t, err, "a request without a browser binding must not be stored")
	a, err := s.CreateAuthRequest(ctx, &oidc.AuthRequest{
		ClientID: "app", RedirectURI: "http://127.0.0.1:8012/callback",
		CodeChallenge: "challenge", CodeChallengeMethod: oidc.CodeChallengeMethodS256,
		ResponseType: oidc.ResponseTypeCode, Scopes: []string{"openid"},
	}, "")
	require.NoError(t, err)
	id, err := s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
	require.NoError(t, err)
	require.NoError(t, s.CompleteSessionLogin(ctx, a.GetID(), id, time.Now().UTC()))
	require.NoError(t, s.SaveAuthCode(ctx, a.GetID(), "code"))
	results := make(chan error, 2)
	for range 2 {
		go func() {
			request, exchangeErr := s.AuthRequestByCode(ctx, "code")
			if exchangeErr == nil {
				_, _, exchangeErr = s.CreateAccessToken(ctx, request)
			}
			results <- exchangeErr
		}()
	}
	successes := 0
	for range 2 {
		if <-results == nil {
			successes++
		}
	}
	require.Equal(t, 1, successes, "only one concurrent exchange may consume a code")
	require.ErrorIs(t, s.DeleteAuthRequest(ctx, a.GetID()), oidc.ErrInvalidGrant())
}

func TestRefreshTokenRotatesAndSessionEnds(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id, err := s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
	require.NoError(t, err)
	first := newRefreshChain(t, s, id)
	r, err := s.TokenRequestByRefreshToken(ctx, first)
	require.NoError(t, err)
	_, second, _, err := s.CreateAccessAndRefreshTokens(ctx, r, first)
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	_, err = s.TokenRequestByRefreshToken(ctx, second)
	require.NoError(t, err)

	authTime := time.Now().UTC().Add(-time.Hour)
	cookie, err := s.CreateSession(ctx, id, authTime)
	require.NoError(t, err)
	actual, restoredAuthTime, err := s.SessionUser(ctx, cookie)
	require.NoError(t, err)
	require.Equal(t, id, actual)
	require.WithinDuration(t, authTime, restoredAuthTime, time.Microsecond)
	require.Error(t, s.TerminateSession(ctx, id, "app"), "the provider hook cannot log out without browser validation")
	_, _, err = s.SessionUser(ctx, cookie)
	require.NoError(t, err)
	require.NoError(t, s.TerminateBrowserSession(ctx, cookie, id, "app"))
	_, _, err = s.SessionUser(ctx, cookie)
	require.Error(t, err)
	_, err = s.TokenRequestByRefreshToken(ctx, second)
	require.True(t, errors.Is(err, op.ErrInvalidRefreshToken))
}

func TestNarrowedRefreshKeepsOriginalScopesOnReplacement(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	userID, err := s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
	require.NoError(t, err)
	authTime := time.Now().UTC()
	original := []string{"openid", "email", "offline_access"}
	first := issueRefresh(t, s, userID, "openid email offline_access", authTime)

	request, err := s.TokenRequestByRefreshToken(ctx, first)
	require.NoError(t, err)
	request.SetCurrentScopes([]string{"openid"})
	require.Equal(t, []string{"openid"}, request.GetScopes())
	_, second, _, err := s.CreateAccessAndRefreshTokens(ctx, request, first)
	require.NoError(t, err)

	replacement, err := s.TokenRequestByRefreshToken(ctx, second)
	require.NoError(t, err)
	require.Equal(t, original, replacement.GetScopes(), "narrowing one access token must not narrow future refreshes")
}

func TestRefreshClaimsAreLoadedBeforeRotation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	userID, err := s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
	require.NoError(t, err)
	first := newRefreshChain(t, s, userID)
	ctx, state := TrackTokenRequest(ctx)
	request, err := s.TokenRequestByRefreshToken(ctx, first)
	require.NoError(t, err)
	require.False(t, state.StorageFailed())

	// Token creation must not need another roles query after the old refresh
	// token is consumed. The request-local snapshot supplies both JWT hooks.
	require.NoError(t, s.db.Exec("ALTER TABLE user_roles RENAME TO user_roles_unavailable").Error)
	t.Cleanup(func() {
		require.NoError(t, s.db.Exec("ALTER TABLE user_roles_unavailable RENAME TO user_roles").Error)
	})
	_, _, _, err = s.CreateAccessAndRefreshTokens(ctx, request, first)
	require.NoError(t, err)
	info := new(oidc.UserInfo)
	require.NoError(t, s.SetUserinfoFromScopes(ctx, info, userID, "", nil))
	require.Equal(t, "person@example.com", info.Email)
	require.Equal(t, []string{"user"}, info.Claims["roles"])
	claims, err := s.GetPrivateClaimsFromScopes(ctx, userID, "", nil)
	require.NoError(t, err)
	require.Equal(t, "person@example.com", claims["email"])
	require.Equal(t, []string{"user"}, claims["roles"])
}

func newRefreshChain(t *testing.T, s *Store, userID string) string {
	t.Helper()
	return issueRefresh(t, s, userID, "openid offline_access", time.Now().UTC())
}

func issueRefresh(t *testing.T, s *Store, userID, scopes string, authTime time.Time) string {
	t.Helper()
	digest := hash(uuid.NewString())
	a := &authRequest{ID: uuid.NewString(), ClientID: "app", UserID: userID, Scopes: scopes, AuthTime: &authTime, CodeHash: &digest, CodeUsed: true}
	require.NoError(t, s.db.Create(a).Error)
	_, value, _, err := s.CreateAccessAndRefreshTokens(t.Context(), a, "")
	require.NoError(t, err)
	require.NoError(t, s.DeleteAuthRequest(t.Context(), a.ID))
	return value
}

func rotateRefresh(t *testing.T, s *Store, value string) string {
	t.Helper()
	request, err := s.TokenRequestByRefreshToken(context.Background(), value)
	require.NoError(t, err)
	_, next, _, err := s.CreateAccessAndRefreshTokens(context.Background(), request, value)
	require.NoError(t, err)
	return next
}

type refreshResult struct {
	value string
	err   error
}

func TestRefreshReplayRevokesOnlyItsChain(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	userID, err := s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
	require.NoError(t, err)
	first := newRefreshChain(t, s, userID)
	second := rotateRefresh(t, s, first)
	third := rotateRefresh(t, s, second)
	independent := newRefreshChain(t, s, userID)
	// R1's own 30-day expiry can pass while R3 remains usable. Its used hash
	// must still identify the chain until the original 90-day deadline.
	require.NoError(t, s.db.Model(&refreshToken{}).Where("token_hash = ?", hash(first)).
		Update("expires_at", time.Now().UTC().Add(-time.Hour)).Error)

	used, err := s.TokenRequestByRefreshToken(ctx, first)
	require.NoError(t, err, "used hashes must remain available for replay detection")
	_, _, _, err = s.CreateAccessAndRefreshTokens(ctx, used, first)
	require.ErrorIs(t, err, op.ErrInvalidRefreshToken)
	_, err = s.TokenRequestByRefreshToken(ctx, third)
	require.ErrorIs(t, err, op.ErrInvalidRefreshToken)
	_, err = s.TokenRequestByRefreshToken(ctx, independent)
	require.NoError(t, err, "a different sign-in must keep its refresh token")

	var old refreshToken
	require.NoError(t, s.db.First(&old, "token_hash = ?", hash(first)).Error)
	require.NotNil(t, old.UsedAt)
	var family refreshFamily
	require.NoError(t, s.db.First(&family, "id = ?", old.FamilyID).Error)
	require.NotNil(t, family.RevokedAt)
}

func TestConcurrentRefreshReplayRevokesReplacement(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	userID, err := s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
	require.NoError(t, err)
	first := newRefreshChain(t, s, userID)
	request, err := s.TokenRequestByRefreshToken(ctx, first)
	require.NoError(t, err)

	results := make(chan refreshResult, 2)
	for range 2 {
		go func() {
			_, value, _, err := s.CreateAccessAndRefreshTokens(ctx, request, first)
			results <- refreshResult{value, err}
		}()
	}
	one, two := <-results, <-results
	success, replay := one, two
	if success.err != nil {
		success, replay = two, one
	}
	require.NoError(t, success.err)
	require.NotEmpty(t, success.value)
	require.ErrorIs(t, replay.err, op.ErrInvalidRefreshToken)
	_, err = s.TokenRequestByRefreshToken(ctx, success.value)
	require.ErrorIs(t, err, op.ErrInvalidRefreshToken)
}

func TestConcurrentLogoutAndRefreshLeavesNoLiveToken(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	userID, err := s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
	require.NoError(t, err)
	first := newRefreshChain(t, s, userID)
	request, err := s.TokenRequestByRefreshToken(ctx, first)
	require.NoError(t, err)
	cookie, err := s.CreateSession(ctx, userID, time.Now().UTC())
	require.NoError(t, err)

	start := make(chan struct{})
	refreshed := make(chan refreshResult, 1)
	loggedOut := make(chan error, 1)
	go func() {
		<-start
		_, value, _, err := s.CreateAccessAndRefreshTokens(ctx, request, first)
		refreshed <- refreshResult{value, err}
	}()
	go func() {
		<-start
		loggedOut <- s.TerminateBrowserSession(ctx, cookie, userID, "app")
	}()
	close(start)
	result := <-refreshed
	require.NoError(t, <-loggedOut)
	if result.err == nil {
		_, err = s.TokenRequestByRefreshToken(ctx, result.value)
		require.ErrorIs(t, err, op.ErrInvalidRefreshToken)
	} else {
		require.ErrorIs(t, result.err, op.ErrInvalidRefreshToken)
	}
}

func TestAuthRequestForBrowserRejectsMalformedID(t *testing.T) {
	s := testStore(t)
	binding, err := NewBrowserBinding()
	require.NoError(t, err)
	_, err = s.AuthRequestForBrowser(t.Context(), "\x00", binding)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound)
}

func TestRevokingUsedRefreshTokenEndsItsChain(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	userID, err := s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
	require.NoError(t, err)
	first := newRefreshChain(t, s, userID)
	second := rotateRefresh(t, s, first)
	independent := newRefreshChain(t, s, userID)
	require.NoError(t, s.db.Model(&refreshToken{}).Where("token_hash = ?", hash(first)).
		Update("expires_at", time.Now().UTC().Add(-time.Hour)).Error)

	owner, tokenID, err := s.GetRefreshTokenInfo(ctx, "app", first)
	require.NoError(t, err)
	require.Equal(t, userID, owner)
	require.Nil(t, s.RevokeToken(ctx, tokenID, owner, "app"))
	_, err = s.TokenRequestByRefreshToken(ctx, second)
	require.ErrorIs(t, err, op.ErrInvalidRefreshToken)
	_, err = s.TokenRequestByRefreshToken(ctx, independent)
	require.NoError(t, err)
}

func TestRefreshTokenCannotOutliveOriginalSignIn(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id, err := s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
	require.NoError(t, err)

	for _, tc := range []struct {
		name    string
		elapsed time.Duration
	}{
		{"recent sign-in", 0},
		{"near 90-day limit", 89 * 24 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authTime := time.Now().UTC().Add(-tc.elapsed)
			first := issueRefresh(t, s, id, "openid offline_access", authTime)
			var firstRow refreshToken
			require.NoError(t, s.db.First(&firstRow, "token_hash = ?", hash(first)).Error)
			expectedExpiry := time.Now().UTC().Add(refreshTokenLifetime)
			if deadline := authTime.Add(refreshAbsoluteLifetime); deadline.Before(expectedExpiry) {
				expectedExpiry = deadline
			}
			require.WithinDuration(t, expectedExpiry, firstRow.ExpiresAt, time.Second)
			require.False(t, firstRow.ExpiresAt.After(authTime.Add(refreshAbsoluteLifetime)))

			loaded, err := s.TokenRequestByRefreshToken(ctx, first)
			require.NoError(t, err)
			_, second, _, err := s.CreateAccessAndRefreshTokens(ctx, loaded, first)
			require.NoError(t, err)
			var secondRow refreshToken
			require.NoError(t, s.db.First(&secondRow, "token_hash = ?", hash(second)).Error)
			require.Equal(t, firstRow.AuthTime, secondRow.AuthTime)
			require.WithinDuration(t, expectedExpiry, secondRow.ExpiresAt, time.Second)
			require.False(t, secondRow.ExpiresAt.After(authTime.Add(refreshAbsoluteLifetime)))
		})
	}
}

func TestRefreshTokenRejectsOldAuthentication(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id, err := s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
	require.NoError(t, err)

	for _, authTime := range []time.Time{time.Time{}, time.Now().UTC().Add(-refreshAbsoluteLifetime), time.Now().UTC().Add(-300 * 24 * time.Hour)} {
		request := &authRequest{ClientID: "app", UserID: id, Scopes: "openid offline_access", AuthTime: &authTime}
		_, _, _, err := s.CreateAccessAndRefreshTokens(ctx, request, "")
		require.ErrorIs(t, err, op.ErrInvalidRefreshToken)
	}
	var count int64
	require.NoError(t, s.db.Model(&refreshToken{}).Count(&count).Error)
	require.Zero(t, count)

	// An existing token issued before this policy must not bypass it merely
	// because its individual 30-day expiry is still in the future.
	value := newRefreshChain(t, s, id)
	require.NoError(t, s.db.Model(&refreshToken{}).Where("token_hash = ?", hash(value)).Update("auth_time", time.Now().UTC().Add(-91*24*time.Hour)).Error)
	_, err = s.TokenRequestByRefreshToken(ctx, value)
	require.ErrorIs(t, err, op.ErrInvalidRefreshToken)
}

func TestExpiredCredentialsAreRejected(t *testing.T) {
	s := testStore(t)
	ctx := WithBrowserBinding(context.Background(), mustBrowserBinding(t))
	id, err := s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
	require.NoError(t, err)

	a, err := s.CreateAuthRequest(ctx, &oidc.AuthRequest{
		ClientID: "app", RedirectURI: "http://127.0.0.1:8012/callback",
		CodeChallenge: "challenge", CodeChallengeMethod: oidc.CodeChallengeMethodS256,
		ResponseType: oidc.ResponseTypeCode, Scopes: []string{"openid"},
	}, "")
	require.NoError(t, err)
	require.NoError(t, s.CompleteSessionLogin(ctx, a.GetID(), id, time.Now().UTC()))
	require.NoError(t, s.SaveAuthCode(ctx, a.GetID(), "expired-code"))
	require.NoError(t, s.db.Exec("UPDATE oidc_auth_requests SET code_expires_at = ? WHERE id = ?", time.Now().Add(-time.Minute), a.GetID()).Error)
	_, err = s.AuthRequestByCode(ctx, "expired-code")
	require.Error(t, err)

	refresh := newRefreshChain(t, s, id)
	require.NoError(t, s.db.Exec("UPDATE oidc_refresh_tokens SET expires_at = ? WHERE token_hash = ?", time.Now().Add(-time.Minute), hash(refresh)).Error)
	_, err = s.TokenRequestByRefreshToken(ctx, refresh)
	require.ErrorIs(t, err, op.ErrInvalidRefreshToken)

	cookie, err := s.CreateSession(ctx, id, time.Now().UTC())
	require.NoError(t, err)
	require.NoError(t, s.db.Exec("UPDATE oidc_sessions SET expires_at = ? WHERE id_hash = ?", time.Now().Add(-time.Minute), hash(cookie)).Error)
	_, _, err = s.SessionUser(ctx, cookie)
	require.Error(t, err)
}

func TestCreateAuthRequestEnforcesParameterLimits(t *testing.T) {
	valid := func() *oidc.AuthRequest {
		return &oidc.AuthRequest{
			ClientID:            strings.Repeat("c", MaxAuthorizeClientIDBytes),
			RedirectURI:         "http://127.0.0.1:8012/" + strings.Repeat("r", MaxAuthorizeRedirectURIBytes-len("http://127.0.0.1:8012/")),
			State:               strings.Repeat("s", MaxAuthorizeStateBytes),
			Nonce:               strings.Repeat("n", MaxAuthorizeNonceBytes),
			Scopes:              []string{strings.Repeat("x", MaxAuthorizeScopeBytes)},
			ResponseType:        oidc.ResponseTypeCode,
			CodeChallenge:       strings.Repeat("k", MaxAuthorizeCodeChallengeBytes),
			CodeChallengeMethod: oidc.CodeChallengeMethodS256,
		}
	}

	s := testStore(t)
	ctx := WithBrowserBinding(context.Background(), mustBrowserBinding(t))
	_, err := s.CreateAuthRequest(ctx, valid(), "")
	require.NoError(t, err, "exact boundary values must be accepted")

	for _, tc := range []struct {
		name             string
		mutate           func(*oidc.AuthRequest)
		redirectDisabled bool
	}{
		{"client_id", func(r *oidc.AuthRequest) { r.ClientID += "x" }, true},
		{"redirect_uri", func(r *oidc.AuthRequest) { r.RedirectURI += "x" }, true},
		{"state", func(r *oidc.AuthRequest) { r.State += "x" }, true},
		{"nonce", func(r *oidc.AuthRequest) { r.Nonce += "x" }, false},
		{"scope", func(r *oidc.AuthRequest) { r.Scopes = append(r.Scopes, "a") }, false},
		{"code_challenge", func(r *oidc.AuthRequest) { r.CodeChallenge += "x" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := testStore(t)
			req := valid()
			tc.mutate(req)
			_, err := store.CreateAuthRequest(ctx, req, "")
			require.Error(t, err)
			var oidcErr *oidc.Error
			require.ErrorAs(t, err, &oidcErr)
			require.Equal(t, oidc.InvalidRequest, oidcErr.ErrorType)
			require.Equal(t, tc.redirectDisabled, oidcErr.IsRedirectDisabled())
			var count int64
			require.NoError(t, store.db.Raw("SELECT count(*) FROM oidc_auth_requests").Scan(&count).Error)
			require.Zero(t, count)
		})
	}
}
