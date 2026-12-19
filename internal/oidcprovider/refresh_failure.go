package oidcprovider

import (
	"context"
	"sync/atomic"
)

type tokenRequestStateKey struct{}

type refreshClaims struct {
	subject string
	email   string
	roles   []string
}

// TokenRequestState lets the token endpoint distinguish a database outage
// from an invalid token. It also holds claims loaded before token rotation, so
// ZITADEL does not need another database read after committing the rotation.
type TokenRequestState struct {
	failed atomic.Bool
	claims atomic.Pointer[refreshClaims]
}

// TrackTokenRequest attaches request-local state to the token request.
func TrackTokenRequest(ctx context.Context) (context.Context, *TokenRequestState) {
	state := new(TokenRequestState)
	return context.WithValue(ctx, tokenRequestStateKey{}, state), state
}

func (s *TokenRequestState) StorageFailed() bool { return s.failed.Load() }

func tokenState(ctx context.Context) *TokenRequestState {
	state, _ := ctx.Value(tokenRequestStateKey{}).(*TokenRequestState)
	return state
}

func markTokenStorageFailure(ctx context.Context) {
	if state := tokenState(ctx); state != nil {
		state.failed.Store(true)
	}
}

func cacheRefreshClaims(ctx context.Context, claims refreshClaims) {
	if state := tokenState(ctx); state != nil {
		state.claims.Store(&claims)
	}
}

func cachedRefreshClaims(ctx context.Context, userID string) (refreshClaims, bool) {
	if state := tokenState(ctx); state != nil {
		if claims := state.claims.Load(); claims != nil && claims.subject == userID {
			return *claims, true
		}
	}
	return refreshClaims{}, false
}
