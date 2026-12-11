package services

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"tavily-proxy/server/internal/db"
	"tavily-proxy/server/internal/models"
)

// Beijing time is UTC+8 with no daylight saving, so fixed instants
// below have unambiguous Beijing wall-clock times:
//   - 2026-12-11 06:00 UTC == 2026-12-11 14:00 CST
//   - 2026-12-10 15:30 UTC == 2026-12-10 23:30 CST
//   - 2026-12-10 16:30 UTC == 2026-12-11 00:30 CST

func testStatsService(t *testing.T) (*StatsService, func()) {
	t.Helper()
	database, err := db.Open(filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := database.DB()
	return NewStatsService(database), func() { _ = sqlDB.Close() }
}

func statsCount(t *testing.T, svc *StatsService, granularity, bucket, endpoint string) int64 {
	t.Helper()
	var rs models.RequestStat
	err := svc.db.WithContext(context.Background()).First(&rs,
		"granularity = ? AND bucket = ? AND endpoint = ?", granularity, bucket, endpoint).Error
	if err != nil {
		return 0
	}
	return rs.Count
}

func TestStats_RecordRequestBucketsInShanghai(t *testing.T) {
	svc, cleanup := testStatsService(t)
	defer cleanup()
	ctx := context.Background()

	// 06:00 UTC is 14:00 in Beijing: same calendar day, Beijing hour.
	if err := svc.RecordRequest(ctx, "/search", time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if got := statsCount(t, svc, "hour", "2026-12-11 14:00", ""); got != 1 {
		t.Fatalf("hour bucket 14:00 CST = %d, want 1", got)
	}
	if got := statsCount(t, svc, "hour", "2026-12-11 06:00", ""); got != 0 {
		t.Fatalf("UTC hour bucket 06:00 should not exist, count = %d", got)
	}
	if got := statsCount(t, svc, "day", "2026-12-11", ""); got != 1 {
		t.Fatalf("day bucket 2026-12-11 = %d, want 1", got)
	}

	// 15:30 UTC is 23:30 in Beijing on Dec 10; 16:30 UTC is 00:30
	// in Beijing on Dec 11. The UTC day is Dec 10 for both, the
	// Beijing day is not.
	if err := svc.RecordRequest(ctx, "/search", time.Date(2026, 12, 10, 15, 30, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if err := svc.RecordRequest(ctx, "/search", time.Date(2026, 12, 10, 16, 30, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if got := statsCount(t, svc, "day", "2026-12-10", ""); got != 1 {
		t.Fatalf("Beijing day 2026-12-10 = %d, want 1", got)
	}
	if got := statsCount(t, svc, "day", "2026-12-11", ""); got != 2 {
		t.Fatalf("Beijing day 2026-12-11 = %d, want 2", got)
	}
	if got := statsCount(t, svc, "hour", "2026-12-11 00:00", ""); got != 1 {
		t.Fatalf("Beijing hour 2026-12-11 00:00 = %d, want 1", got)
	}
}

func TestStats_GetTodayFollowsBeijingDay(t *testing.T) {
	svc, cleanup := testStatsService(t)
	defer cleanup()
	ctx := context.Background()

	// One request at 00:30 Beijing on Dec 11 (16:30 UTC Dec 10).
	if err := svc.RecordRequest(ctx, "/search", time.Date(2026, 12, 10, 16, 30, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	// "Now" is 00:30 Beijing Dec 11: today must count it, even
	// though the UTC day is still Dec 10.
	svc.nowFn = func() time.Time { return time.Date(2026, 12, 10, 16, 30, 0, 0, time.UTC) }
	stats, err := svc.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.TodayRequests != 1 {
		t.Fatalf("today_requests at 00:30 CST = %d, want 1", stats.TodayRequests)
	}
	// "Now" is 23:30 Beijing Dec 10: the same request is tomorrow's,
	// so today must be 0.
	svc.nowFn = func() time.Time { return time.Date(2026, 12, 10, 15, 30, 0, 0, time.UTC) }
	stats, err = svc.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.TodayRequests != 0 {
		t.Fatalf("today_requests at 23:30 CST Dec 10 = %d, want 0", stats.TodayRequests)
	}
}

func TestStats_TimeSeriesLabelsInShanghai(t *testing.T) {
	svc, cleanup := testStatsService(t)
	defer cleanup()
	ctx := context.Background()

	svc.nowFn = func() time.Time { return time.Date(2026, 12, 11, 6, 5, 0, 0, time.UTC) } // 14:05 CST
	ts, err := svc.TimeSeries(ctx, "hour")
	if err != nil {
		t.Fatal(err)
	}
	if len(ts.Labels) != 24 {
		t.Fatalf("hour labels = %d, want 24", len(ts.Labels))
	}
	if ts.Labels[23] != "12-11 14:00" {
		t.Fatalf("last hour label = %q, want 12-11 14:00", ts.Labels[23])
	}
	if ts.Labels[0] != "12-10 15:00" {
		t.Fatalf("first hour label = %q, want 12-10 15:00", ts.Labels[0])
	}
}

func TestStats_RebuildFromLogsShiftsToShanghai(t *testing.T) {
	svc, cleanup := testStatsService(t)
	defer cleanup()
	ctx := context.Background()

	logs := []models.RequestLog{
		{RequestID: "a", Endpoint: "/search", StatusCode: 200, CreatedAt: time.Date(2026, 12, 11, 6, 2, 0, 0, time.UTC)},  // 14:02 CST
		{RequestID: "b", Endpoint: "/search", StatusCode: 200, CreatedAt: time.Date(2026, 12, 10, 16, 30, 0, 0, time.UTC)}, // 00:30 CST Dec 11
		{RequestID: "c", Endpoint: "/extract", StatusCode: 200, CreatedAt: time.Date(2026, 11, 16, 7, 41, 0, 0, time.UTC)},  // 15:41 CST Nov 16
	}
	for _, l := range logs {
		if err := svc.db.WithContext(ctx).Create(&l).Error; err != nil {
			t.Fatal(err)
		}
	}
	n, err := svc.RebuildFromLogs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("rebuild log count = %d, want 3", n)
	}
	// Hour buckets: the two Dec 11 Beijing requests land in different
	// Beijing hours, none in the UTC hours.
	if got := statsCount(t, svc, "hour", "2026-12-11 14:00", ""); got != 1 {
		t.Fatalf("hour 2026-12-11 14:00 = %d, want 1", got)
	}
	if got := statsCount(t, svc, "hour", "2026-12-11 00:00", ""); got != 1 {
		t.Fatalf("hour 2026-12-11 00:00 = %d, want 1", got)
	}
	if got := statsCount(t, svc, "hour", "2026-12-11 06:00", ""); got != 0 {
		t.Fatalf("UTC hour bucket should not exist, count = %d", got)
	}
	if got := statsCount(t, svc, "hour", "2026-11-16 15:00", ""); got != 1 {
		t.Fatalf("hour 2026-11-16 15:00 = %d, want 1", got)
	}
	// Totals per granularity must match the log totals: 3 rows for
	// all-requests, 2 for /search.
	for _, g := range []string{"hour", "day", "month"} {
		var total int64
		if err := svc.db.WithContext(ctx).Model(&models.RequestStat{}).
			Select("COALESCE(SUM(count),0)").Where("granularity = ? AND endpoint = ?", g, "").
			Scan(&total).Error; err != nil {
			t.Fatal(err)
		}
		if total != 3 {
			t.Fatalf("granularity %s all-requests total = %d, want 3", g, total)
		}
		var search int64
		if err := svc.db.WithContext(ctx).Model(&models.RequestStat{}).
			Select("COALESCE(SUM(count),0)").Where("granularity = ? AND endpoint = ?", g, "/search").
			Scan(&search).Error; err != nil {
			t.Fatal(err)
		}
		if search != 2 {
			t.Fatalf("granularity %s /search total = %d, want 2", g, search)
		}
	}
}

func TestStats_MigrateStatsToShanghaiRunsOnce(t *testing.T) {
	svc, cleanup := testStatsService(t)
	defer cleanup()
	ctx := context.Background()
	settings := NewSettingsService(svc.db)

	if err := svc.db.WithContext(ctx).Create(&models.RequestLog{
		RequestID: "a", Endpoint: "/search", StatusCode: 200,
		CreatedAt: time.Date(2026, 12, 11, 6, 2, 0, 0, time.UTC),
	}).Error; err != nil {
		t.Fatal(err)
	}
	rebuilt, err := svc.MigrateStatsToShanghai(ctx, settings)
	if err != nil || !rebuilt {
		t.Fatalf("first migrate: rebuilt=%v err=%v", rebuilt, err)
	}
	if got := statsCount(t, svc, "hour", "2026-12-11 14:00", ""); got != 1 {
		t.Fatalf("after migrate hour 14:00 = %d, want 1", got)
	}
	rebuilt, err = svc.MigrateStatsToShanghai(ctx, settings)
	if err != nil || rebuilt {
		t.Fatalf("second migrate: rebuilt=%v err=%v, want false", rebuilt, err)
	}
	if got := statsCount(t, svc, "hour", "2026-12-11 14:00", ""); got != 1 {
		t.Fatalf("after second migrate hour 14:00 = %d, want 1 (no double count)", got)
	}
}
