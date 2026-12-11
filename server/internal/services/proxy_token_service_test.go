package services

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"tavily-proxy/server/internal/db"
	"tavily-proxy/server/internal/secretbox"
)

func testProxyTokenService(t *testing.T) (*ProxyTokenService, *MasterKeyService, func()) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	database, err := db.Open(filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := database.DB()
	cleanup := func() { _ = sqlDB.Close() }

	ctx := context.Background()
	master := NewMasterKeyService(database, logger)
	if err := master.LoadOrCreate(ctx); err != nil {
		t.Fatal(err)
	}
	// Encrypt at rest, like production: the cipher key is a fixed
	// test-only value, never a real credential.
	cipher, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	svc := NewProxyTokenService(database, logger).WithCipher(cipher).WithMaster(master)
	return svc, master, cleanup
}

func TestProxyToken_MigrateLegacyCreatesDefaultToken(t *testing.T) {
	svc, master, cleanup := testProxyTokenService(t)
	defer cleanup()
	ctx := context.Background()

	migrated, err := svc.MigrateLegacy(ctx)
	if err != nil || !migrated {
		t.Fatalf("migrate: migrated=%v err=%v", migrated, err)
	}
	tokens, err := svc.List(ctx)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("list: %d tokens err=%v", len(tokens), err)
	}
	tok := tokens[0]
	if tok.Name != "默认" || !tok.IsLegacy || !tok.IsActive || tok.QuotaLimit != 0 || tok.MonthlyRefresh {
		t.Fatalf("unexpected migrated token: %+v", tok)
	}
	if tok.Token != master.GetProxy() {
		t.Fatalf("migrated token value does not match legacy proxy key")
	}
	// Second migration is a no-op: deleting the legacy token later is
	// never undone by a restart.
	migrated, err = svc.MigrateLegacy(ctx)
	if err != nil || migrated {
		t.Fatalf("second migrate: migrated=%v err=%v", migrated, err)
	}
	if tokens, _ := svc.List(ctx); len(tokens) != 1 {
		t.Fatalf("second migrate changed token count to %d", len(tokens))
	}
}

func TestProxyToken_ResolveAdminAndToken(t *testing.T) {
	svc, master, cleanup := testProxyTokenService(t)
	defer cleanup()
	ctx := context.Background()

	if _, err := svc.MigrateLegacy(ctx); err != nil {
		t.Fatal(err)
	}
	created, plain, err := svc.Create(ctx, "client-a", 10, true, nil)
	if err != nil {
		t.Fatal(err)
	}

	res, err := svc.Resolve(ctx, master.Get())
	if err != nil || !res.IsAdmin || res.Token != nil {
		t.Fatalf("admin resolve: %+v err=%v", res, err)
	}
	res, err = svc.Resolve(ctx, plain)
	if err != nil || res.IsAdmin || res.Token == nil || res.Token.ID != created.ID {
		t.Fatalf("token resolve: %+v err=%v", res, err)
	}
	if _, err := svc.Resolve(ctx, "no-such-token"); !errors.Is(err, ErrProxyTokenNotFound) {
		t.Fatalf("unknown token: err=%v", err)
	}
	if _, err := svc.Resolve(ctx, ""); !errors.Is(err, ErrProxyTokenNotFound) {
		t.Fatalf("empty token: err=%v", err)
	}
}

func TestProxyToken_QuotaEnforced(t *testing.T) {
	svc, _, cleanup := testProxyTokenService(t)
	defer cleanup()
	ctx := context.Background()

	_, plain, err := svc.Create(ctx, "limited", 2, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Resolve(ctx, plain)
	if err != nil {
		t.Fatal(err)
	}
	id := res.Token.ID
	for i := 0; i < 2; i++ {
		if _, err := svc.CheckAndConsume(ctx, id); err != nil {
			t.Fatalf("consume %d: %v", i+1, err)
		}
	}
	if _, err := svc.CheckAndConsume(ctx, id); !errors.Is(err, ErrProxyTokenQuotaExceeded) {
		t.Fatalf("third consume: err=%v want quota exceeded", err)
	}
	got, err := svc.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.UsedTotal != 2 || got.UsedPeriod != 2 || got.UsedToday != 2 {
		t.Fatalf("counters: total=%d period=%d today=%d", got.UsedTotal, got.UsedPeriod, got.UsedToday)
	}
	// Unlimited tokens never hit the quota error.
	_, plain0, err := svc.Create(ctx, "unlimited", 0, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	res0, _ := svc.Resolve(ctx, plain0)
	for i := 0; i < 5; i++ {
		if _, err := svc.CheckAndConsume(ctx, res0.Token.ID); err != nil {
			t.Fatalf("unlimited consume %d: %v", i+1, err)
		}
	}
}

func TestProxyToken_ExpiryAndInactive(t *testing.T) {
	svc, _, cleanup := testProxyTokenService(t)
	defer cleanup()
	ctx := context.Background()

	past := time.Now().Add(-time.Hour)
	_, plain, err := svc.Create(ctx, "expired", 0, false, &past)
	if err != nil {
		t.Fatal(err)
	}
	res, _ := svc.Resolve(ctx, plain)
	if _, err := svc.CheckAndConsume(ctx, res.Token.ID); !errors.Is(err, ErrProxyTokenExpired) {
		t.Fatalf("expired consume: err=%v", err)
	}

	_, plain2, err := svc.Create(ctx, "off", 0, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	res2, _ := svc.Resolve(ctx, plain2)
	inactive := false
	if _, err := svc.Update(ctx, res2.Token.ID, ProxyTokenUpdate{IsActive: &inactive}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CheckAndConsume(ctx, res2.Token.ID); !errors.Is(err, ErrProxyTokenInactive) {
		t.Fatalf("inactive consume: err=%v", err)
	}
}

func TestProxyToken_MonthlyAndDailyRollover(t *testing.T) {
	svc, _, cleanup := testProxyTokenService(t)
	defer cleanup()
	ctx := context.Background()

	// Freeze "now" in the service so rollover is deterministic.
	fixed := time.Date(2026, 12, 11, 10, 0, 0, 0, svc.loc)
	svc.nowFn = func() time.Time { return fixed }

	_, plain, err := svc.Create(ctx, "monthly", 100, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, _ := svc.Resolve(ctx, plain)
	id := res.Token.ID
	if _, err := svc.CheckAndConsume(ctx, id); err != nil {
		t.Fatal(err)
	}
	// Pretend last month's counters are still stored: directly
	// rewrite them to last month / yesterday.
	if err := svc.db.WithContext(ctx).Exec(
		"UPDATE proxy_tokens SET used_period = 5, used_today = 3, period_key = '2026-11', today_key = '2026-12-10' WHERE id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CheckAndConsume(ctx, id); err != nil {
		t.Fatal(err)
	}
	got, err := svc.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	// Total keeps accumulating (1 + 1), period/today reset then +1.
	if got.UsedTotal != 2 || got.UsedPeriod != 1 || got.UsedToday != 1 {
		t.Fatalf("after rollover: total=%d period=%d today=%d", got.UsedTotal, got.UsedPeriod, got.UsedToday)
	}
	if got.PeriodKey != "2026-12" || got.TodayKey != "2026-12-11" {
		t.Fatalf("keys: period=%q today=%q", got.PeriodKey, got.TodayKey)
	}

	// Monthly refresh off: the period is the lifetime total.
	_, plain2, err := svc.Create(ctx, "lifetime", 100, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	res2, _ := svc.Resolve(ctx, plain2)
	if _, err := svc.CheckAndConsume(ctx, res2.Token.ID); err != nil {
		t.Fatal(err)
	}
	got2, _ := svc.Get(ctx, res2.Token.ID)
	if got2.PeriodKey != "lifetime" || got2.UsedPeriod != got2.UsedTotal {
		t.Fatalf("lifetime token: period_key=%q period=%d total=%d", got2.PeriodKey, got2.UsedPeriod, got2.UsedTotal)
	}
}

func TestProxyToken_FlipMonthlyRefreshPreservesCurrentMonth(t *testing.T) {
	svc, _, cleanup := testProxyTokenService(t)
	defer cleanup()
	ctx := context.Background()

	// Freeze "now" so the month is deterministic.
	fixed := time.Date(2026, 12, 11, 10, 0, 0, 0, svc.loc)
	svc.nowFn = func() time.Time { return fixed }

	_, plain, err := svc.Create(ctx, "flip", 100, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Resolve(ctx, plain)
	if err != nil {
		t.Fatal(err)
	}
	id := res.Token.ID
	for i := 0; i < 2; i++ {
		if _, err := svc.CheckAndConsume(ctx, id); err != nil {
			t.Fatalf("consume %d: %v", i+1, err)
		}
	}
	// Flip monthly refresh on: the period must keep this month's
	// usage (2), not reset to 0 -- the old bug.
	on := true
	if _, err := svc.Update(ctx, id, ProxyTokenUpdate{MonthlyRefresh: &on}); err != nil {
		t.Fatal(err)
	}
	got, err := svc.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.UsedPeriod != 2 || got.UsedTotal != 2 || got.UsedToday != 2 || got.UsedMonth != 2 {
		t.Fatalf("after flip on: total=%d period=%d today=%d month=%d", got.UsedTotal, got.UsedPeriod, got.UsedToday, got.UsedMonth)
	}
	if got.PeriodKey != "2026-12" || got.MonthKey != "2026-12" {
		t.Fatalf("keys after flip on: period=%q month=%q", got.PeriodKey, got.MonthKey)
	}
	if _, err := svc.CheckAndConsume(ctx, id); err != nil {
		t.Fatal(err)
	}
	got, _ = svc.Get(ctx, id)
	if got.UsedPeriod != 3 || got.UsedTotal != 3 || got.UsedToday != 3 || got.UsedMonth != 3 {
		t.Fatalf("after 3rd consume: total=%d period=%d today=%d month=%d", got.UsedTotal, got.UsedPeriod, got.UsedToday, got.UsedMonth)
	}
	// Flip off: the period becomes the lifetime total.
	off := false
	if _, err := svc.Update(ctx, id, ProxyTokenUpdate{MonthlyRefresh: &off}); err != nil {
		t.Fatal(err)
	}
	got, _ = svc.Get(ctx, id)
	if got.PeriodKey != "lifetime" || got.UsedPeriod != got.UsedTotal {
		t.Fatalf("after flip off: period_key=%q period=%d total=%d", got.PeriodKey, got.UsedPeriod, got.UsedTotal)
	}
	// Flip on again: the period is restored from the tracked month
	// usage, not from 0.
	if _, err := svc.Update(ctx, id, ProxyTokenUpdate{MonthlyRefresh: &on}); err != nil {
		t.Fatal(err)
	}
	got, _ = svc.Get(ctx, id)
	if got.UsedPeriod != 3 || got.UsedMonth != 3 {
		t.Fatalf("after flip on again: period=%d month=%d want 3", got.UsedPeriod, got.UsedMonth)
	}
	// Next month: both the period and the month counter roll over.
	svc.nowFn = func() time.Time { return time.Date(2027, 1, 5, 10, 0, 0, 0, svc.loc) }
	if _, err := svc.CheckAndConsume(ctx, id); err != nil {
		t.Fatal(err)
	}
	got, _ = svc.Get(ctx, id)
	if got.UsedTotal != 4 || got.UsedPeriod != 1 || got.UsedToday != 1 || got.UsedMonth != 1 {
		t.Fatalf("after month rollover: total=%d period=%d today=%d month=%d", got.UsedTotal, got.UsedPeriod, got.UsedToday, got.UsedMonth)
	}
	if got.PeriodKey != "2027-01" || got.MonthKey != "2027-01" {
		t.Fatalf("keys after rollover: period=%q month=%q", got.PeriodKey, got.MonthKey)
	}
}

func TestProxyToken_BackfillMonthCounters(t *testing.T) {
	svc, _, cleanup := testProxyTokenService(t)
	defer cleanup()
	ctx := context.Background()

	fixed := time.Date(2026, 12, 11, 10, 0, 0, 0, svc.loc)
	svc.nowFn = func() time.Time { return fixed }

	// A token created this month, used twice, then rewritten as an
	// old-binary row (empty month columns) with its period counter
	// reset to 0 by the old flip bug. Backfill must restore both
	// from the lifetime total.
	_, plain, err := svc.Create(ctx, "this-month", 0, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Resolve(ctx, plain)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := svc.CheckAndConsume(ctx, res.Token.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.db.WithContext(ctx).Exec(
		"UPDATE proxy_tokens SET created_at='2026-12-11 10:00:00+00:00', month_key='', used_month=0, used_period=0 WHERE id = ?", res.Token.ID).Error; err != nil {
		t.Fatal(err)
	}
	// A token created last month: only today's usage (none) is known
	// to be in this month, so the backfill is conservatively 0.
	_, plain2, err := svc.Create(ctx, "old", 0, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := svc.Resolve(ctx, plain2)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.db.WithContext(ctx).Exec(
		"UPDATE proxy_tokens SET created_at='2026-11-05 00:00:00+00:00', month_key='', used_month=0, used_total=5, used_today=0, today_key='2026-11-30', used_period=5, period_key='2026-12' WHERE id = ?", res2.Token.ID).Error; err != nil {
		t.Fatal(err)
	}
	n, err := svc.BackfillMonthCounters(ctx)
	if err != nil || n != 2 {
		t.Fatalf("backfill: n=%d err=%v", n, err)
	}
	got, err := svc.Get(ctx, res.Token.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.UsedMonth != 2 || got.UsedPeriod != 2 || got.MonthKey != "2026-12" {
		t.Fatalf("this-month backfill: month=%d period=%d month_key=%q", got.UsedMonth, got.UsedPeriod, got.MonthKey)
	}
	got2, err := svc.Get(ctx, res2.Token.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got2.UsedMonth != 0 || got2.UsedPeriod != 0 {
		t.Fatalf("old-token backfill: month=%d period=%d want 0", got2.UsedMonth, got2.UsedPeriod)
	}
	// Second backfill is a no-op: month keys are filled now.
	n, err = svc.BackfillMonthCounters(ctx)
	if err != nil || n != 0 {
		t.Fatalf("second backfill: n=%d err=%v", n, err)
	}
}

func TestProxyToken_ResetAndDelete(t *testing.T) {
	svc, master, cleanup := testProxyTokenService(t)
	defer cleanup()
	ctx := context.Background()

	if _, err := svc.MigrateLegacy(ctx); err != nil {
		t.Fatal(err)
	}
	legacy, err := svc.GetLegacy(ctx)
	if err != nil || legacy == nil {
		t.Fatal(err)
	}
	oldValue := legacy.Token
	_, plain, err := svc.Reset(ctx, legacy.ID)
	if err != nil {
		t.Fatal(err)
	}
	if plain == oldValue {
		t.Fatalf("reset did not change the value")
	}
	if master.GetProxy() != plain {
		t.Fatalf("legacy reset did not sync settings.proxy_key")
	}
	if _, err := svc.Resolve(ctx, oldValue); !errors.Is(err, ErrProxyTokenNotFound) {
		t.Fatalf("old legacy value still resolves: %v", err)
	}
	// The legacy token cannot be deleted.
	if err := svc.Delete(ctx, legacy.ID); !errors.Is(err, ErrProxyTokenLegacyDelete) {
		t.Fatalf("delete legacy: err=%v", err)
	}
	// An ordinary token can.
	_, plain2, err := svc.Create(ctx, "temp", 0, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	res2, _ := svc.Resolve(ctx, plain2)
	if err := svc.Delete(ctx, res2.Token.ID); err != nil {
		t.Fatalf("delete ordinary: %v", err)
	}
	if _, err := svc.Resolve(ctx, plain2); !errors.Is(err, ErrProxyTokenNotFound) {
		t.Fatalf("deleted token still resolves: %v", err)
	}
}
