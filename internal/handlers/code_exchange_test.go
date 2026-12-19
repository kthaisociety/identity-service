package handlers

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const appCallback = "http://127.0.0.1:8012/callback"

// Pin the library boundary on which code replay handling depends. A marked
// request must survive validation intact and reach exactly one creation hook.
type markedCode struct{ op.AuthRequest }

type exchangeProbe struct {
	op.Storage
	mark         bool
	failAt       string
	calls        []string
	onSign       func()
	jti, refresh string
}

func (p *prototype) withProbe(t *testing.T, probe *exchangeProbe) *prototype {
	t.Helper()
	probe.Storage = p.provider.Storage()
	provider, err := op.NewProvider(&op.Config{CodeMethodS256: true, GrantTypeRefreshToken: true, CryptoKeyId: "identity-v1"}, probe, op.StaticIssuer(p.issuer), op.WithAllowInsecure())
	require.NoError(t, err)
	client := *p
	client.router = NewPublicRouter(Deps{Provider: provider})
	return &client
}

func (s *exchangeProbe) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	a, err := s.Storage.AuthRequestByCode(ctx, code)
	if err == nil && s.mark {
		return markedCode{a}, nil
	}
	return a, err
}

func (s *exchangeProbe) CreateAccessToken(ctx context.Context, r op.TokenRequest) (string, time.Time, error) {
	s.calls = append(s.calls, "access")
	if _, ok := r.(markedCode); ok {
		return "", time.Time{}, oidc.ErrInvalidGrant()
	}
	return s.Storage.CreateAccessToken(ctx, r)
}

func (s *exchangeProbe) CreateAccessAndRefreshTokens(ctx context.Context, r op.TokenRequest, value string) (string, string, time.Time, error) {
	s.calls = append(s.calls, "pair")
	if _, ok := r.(markedCode); ok {
		return "", "", time.Time{}, oidc.ErrInvalidGrant()
	}
	id, refresh, exp, err := s.Storage.CreateAccessAndRefreshTokens(ctx, r, value)
	s.jti, s.refresh = id, refresh
	return id, refresh, exp, err
}

func (s *exchangeProbe) SigningKey(ctx context.Context) (op.SigningKey, error) {
	step := "access signing"
	if len(s.calls) == 2 {
		step = "ID signing"
	} else if s.onSign != nil {
		s.onSign()
	}
	s.calls = append(s.calls, step)
	if s.failAt == step {
		return nil, errors.New("private signing error")
	}
	return s.Storage.SigningKey(ctx)
}

func (s *exchangeProbe) DeleteAuthRequest(ctx context.Context, id string) error {
	s.calls = append(s.calls, "delete")
	if s.failAt == "delete" {
		return errors.New("private delete error")
	}
	return s.Storage.DeleteAuthRequest(ctx, id)
}

func TestZitadelExchangeHooks(t *testing.T) {
	p := newPrototype(t)
	for _, tc := range []struct {
		name, id, secret, redirect, failAt string
		calls                              []string
	}{
		{"client", "other", "other-secret", appCallback, "", nil},
		{"credentials", "app", "wrong", appCallback, "", nil},
		{"redirect", "app", "secret", appCallback + "/", "", nil},
		{"PKCE", "app", "secret", appCallback, "", nil},
		{"offline", "app", "secret", appCallback, "", []string{"pair"}},
		{"online", "app", "secret", appCallback, "", []string{"access"}},
		{"access signing", "app", "secret", appCallback, "access signing", []string{"pair", "access signing"}},
		{"ID signing", "app", "secret", appCallback, "ID signing", []string{"pair", "access signing", "ID signing"}},
		{"delete", "app", "secret", appCallback, "delete", []string{"pair", "access signing", "ID signing", "delete"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, verifier := p.signIn(t)
			if tc.name == "PKCE" {
				verifier += "x"
			}
			if tc.name == "online" {
				require.NoError(t, p.db.Exec("UPDATE oidc_auth_requests SET scopes='openid' WHERE NOT code_used").Error)
			}
			probe := &exchangeProbe{mark: tc.failAt == "", failAt: tc.failAt}
			client := p.withProbe(t, probe)
			w := client.exchange(code, verifier, tc.id, tc.secret, tc.redirect)
			require.Equal(t, tc.calls, probe.calls)
			require.NotContains(t, w.Body.String(), "access_token")
			require.NotContains(t, w.Body.String(), "refresh_token")
			require.NotContains(t, w.Body.String(), "id_token")
			if tc.failAt != "" {
				require.Equal(t, http.StatusInternalServerError, w.Code)
				require.JSONEq(t, `{"error":"server_error"}`, w.Body.String())
				require.NotEmpty(t, probe.refresh)
				require.Equal(t, 400, p.refresh(probe.refresh, "app", "secret").Code)
				require.Equal(t, 404, checkStatus(p.internalRouter(), "internal-secret", "app", "secret", tokenBody(probe.jti)).Code)
			} else {
				require.GreaterOrEqual(t, w.Code, 400)
				require.Less(t, w.Code, 500)
				if tc.calls != nil {
					require.JSONEq(t, `{"error":"invalid_grant"}`, w.Body.String())
				}
			}
		})
	}
	var issued, staged int
	require.NoError(t, p.db.Raw("SELECT count(*) FROM oidc_sign_ins WHERE state='issued'").Scan(&issued).Error)
	require.Zero(t, issued)
	require.NoError(t, p.db.Raw("SELECT count(*) FROM oidc_sign_ins WHERE state='issuing'").Scan(&staged).Error)
	require.Equal(t, 3, staged)
}
