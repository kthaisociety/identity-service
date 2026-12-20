package oidcprovider

import (
	"bytes"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/kthaisociety/identity-service/internal/safelog"
	"github.com/stretchr/testify/require"
)

func TestSharedSignInLimit(t *testing.T) {
	server := miniredis.RunT(t)
	now := time.Unix(1700000000, 0)
	server.SetTime(now)
	cfg := testStoreConfig(t)
	cfg.RedisURL = "redis://" + server.Addr()
	cfg.OAuthRateLimit = 2
	var stores [2]*Store
	for i := range stores {
		s, _, err := NewStore(nil, cfg)
		require.NoError(t, err)
		t.Cleanup(s.Close)
		stores[i] = s
	}
	attempt := func(i int) time.Duration {
		return stores[i].SignInRetryAfter(t.Context(), "/authorize", "192.0.2.1")
	}
	require.Zero(t, attempt(0))
	server.SetTime(now.Add(20 * time.Second))
	require.Zero(t, attempt(1))
	require.Equal(t, 40*time.Second, attempt(0))
	require.Len(t, server.Keys(), 1)
	key := server.Keys()[0]
	require.NotContains(t, key, "192.0.2.1")
	require.Equal(t, time.Minute, server.TTL(key))
	// Advance both Redis TIME and miniredis's independent expiration clock.
	server.SetTime(now.Add(30 * time.Second))
	server.FastForward(10 * time.Second)
	for i := range stores {
		require.Equal(t, 30*time.Second, attempt(i))
	}
	members, err := server.ZMembers(key)
	require.NoError(t, err)
	require.Len(t, members, 2)
	require.Equal(t, 50*time.Second, server.TTL(key))
	server.SetTime(now.Add(time.Minute))
	require.Zero(t, attempt(1))
	require.Equal(t, 20*time.Second, attempt(0))

	var logs bytes.Buffer
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(safelog.New(&logs))
	server.SetError("ERR private-sentinel")
	require.Zero(t, attempt(0))
	require.Zero(t, attempt(0))
	require.Positive(t, attempt(0))
	require.Equal(t, 1, bytes.Count(logs.Bytes(), []byte("Redis sign-in limit unavailable")))
	require.NotContains(t, logs.String(), "private-sentinel")
	require.NotContains(t, logs.String(), "192.0.2.1")
	require.Zero(t, attempt(1))
	server.SetError("")
	require.Equal(t, 20*time.Second, attempt(1))

	server.FastForward(time.Minute)
	require.Empty(t, server.Keys())
	// Both replicas compete for the same two slots at exactly the same timestamp.
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			if attempt(i%2) == 0 {
				admitted.Add(1)
			}
		})
	}
	wg.Wait()
	require.EqualValues(t, 2, admitted.Load())
}

func TestLocalSignInLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := signInLimits{limit: 1}
		require.Zero(t, l.local("/login", "first"))
		time.Sleep(time.Second)
		for i := range maxLocalWindows - 1 {
			require.Zero(t, l.local("/login", strconv.Itoa(i)))
		}
		require.Zero(t, l.local("/login", "extra"))
		require.Positive(t, l.local("/login", "another"))
		require.Zero(t, l.local("/authorize", "new"))
		require.Len(t, l.windows, maxLocalWindows+2)
		time.Sleep(59 * time.Second)
		require.Equal(t, time.Second, l.local("/login", "0"))
		time.Sleep(time.Second)
		var admitted atomic.Int32
		for range 10 {
			go func() {
				if l.local("/login", "0") == 0 {
					admitted.Add(1)
				}
			}()
		}
		synctest.Wait()
		require.EqualValues(t, 1, admitted.Load())
		// The full map expired just after the sweep at second 60. The next
		// sweep at second 65 should restore independent windows for new IPs.
		time.Sleep(4 * time.Second)
		require.Zero(t, l.local("/login", "new-a"))
		require.Zero(t, l.local("/login", "new-b"))
		require.Len(t, l.windows, 3)
	})
}
