package services

import (
	"context"
	"errors"
	"fmt"
	"time"

	"tavily-proxy/server/internal/models"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// statsLocation is the timezone all request statistics are reported
// in: Beijing time. The VPS runs on UTC and the chart was 8 hours
// behind; pool-key monthly reset (jobs/monthly_reset.go) intentionally
// stays on UTC because Tavily billing months are UTC, and proxy-token
// day/month rollover already uses Asia/Shanghai.
func statsLocation() *time.Location {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		// Minimal environments may lack tzdata; Asia/Shanghai is
		// UTC+8 with no daylight saving, so a fixed zone is
		// equivalent. Same fallback as ProxyTokenService.
		loc = time.FixedZone("CST", 8*3600)
	}
	return loc
}

type StatsService struct {
	db    *gorm.DB
	loc   *time.Location
	nowFn func() time.Time
}

func NewStatsService(db *gorm.DB) *StatsService {
	return &StatsService{db: db, loc: statsLocation(), nowFn: time.Now}
}

func (s *StatsService) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

type Stats struct {
	TotalQuota     int64 `json:"total_quota"`
	TotalUsed      int64 `json:"total_used"`
	TotalRemaining int64 `json:"total_remaining"`
	KeyCount       int64 `json:"key_count"`
	ActiveKeyCount int64 `json:"active_key_count"`
	TodayRequests  int64 `json:"today_requests"`
}

type TimeSeriesSeries struct {
	Name string  `json:"name"`
	Data []int64 `json:"data"`
}

type TimeSeries struct {
	Granularity string             `json:"granularity"`
	Labels      []string           `json:"labels"`
	Series      []TimeSeriesSeries `json:"series"`
}

func (s *StatsService) Get(ctx context.Context) (Stats, error) {
	var totalQuota int64
	var totalUsed int64
	var keyCount int64
	var activeKeyCount int64

	if err := s.db.WithContext(ctx).Model(&models.APIKey{}).Count(&keyCount).Error; err != nil {
		return Stats{}, err
	}
	if err := s.db.WithContext(ctx).Model(&models.APIKey{}).Where("is_active = ? AND is_invalid = ? AND used_quota < total_quota", true, false).Count(&activeKeyCount).Error; err != nil {
		return Stats{}, err
	}

	type agg struct {
		TotalQuota int64
		TotalUsed  int64
	}
	var a agg
	if err := s.db.WithContext(ctx).
		Model(&models.APIKey{}).
		Select("COALESCE(SUM(total_quota),0) AS total_quota, COALESCE(SUM(used_quota),0) AS total_used").
		Scan(&a).Error; err != nil {
		return Stats{}, err
	}
	totalQuota = a.TotalQuota
	totalUsed = a.TotalUsed

	now := s.now().In(s.loc)
	todayBucket := now.Format("2006-01-02")
	var todayRequests int64
	{
		var rs models.RequestStat
		err := s.db.WithContext(ctx).First(&rs, "granularity = ? AND bucket = ? AND endpoint = ?", "day", todayBucket, "").Error
		if err != nil {
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return Stats{}, err
			}
		} else {
			todayRequests = rs.Count
		}
	}

	totalRemaining := totalQuota - totalUsed
	if totalRemaining < 0 {
		totalRemaining = 0
	}

	return Stats{
		TotalQuota:     totalQuota,
		TotalUsed:      totalUsed,
		TotalRemaining: totalRemaining,
		KeyCount:       keyCount,
		ActiveKeyCount: activeKeyCount,
		TodayRequests:  todayRequests,
	}, nil
}

func (s *StatsService) TimeSeries(ctx context.Context, granularity string) (TimeSeries, error) {
	now := s.now().In(s.loc)

	var (
		start       time.Time
		points      int
		step        func(time.Time) time.Time
		bucketKey   func(time.Time) string
		labelFormat func(time.Time) string
	)

	switch granularity {
	case "", "hour":
		granularity = "hour"
		// Last 24 hours, inclusive.
		start = time.Date(now.Year(), now.Month(), now.Day(), now.Hour(), 0, 0, 0, now.Location()).Add(-23 * time.Hour)
		points = 24
		step = func(t time.Time) time.Time { return t.Add(time.Hour) }
		bucketKey = func(t time.Time) string { return t.Format("2006-01-02 15:00") }
		labelFormat = func(t time.Time) string { return t.Format("01-02 15:00") }
	case "day":
		start = time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).AddDate(0, 0, -29)
		points = 30
		step = func(t time.Time) time.Time { return t.AddDate(0, 0, 1) }
		bucketKey = func(t time.Time) string { return t.Format("2006-01-02") }
		labelFormat = func(t time.Time) string { return t.Format("01-02") }
	case "month":
		firstOfThisMonth := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
		start = firstOfThisMonth.AddDate(0, -11, 0)
		points = 12
		step = func(t time.Time) time.Time { return t.AddDate(0, 1, 0) }
		bucketKey = func(t time.Time) string { return t.Format("2006-01") }
		labelFormat = func(t time.Time) string { return t.Format("2006-01") }
	default:
		return TimeSeries{}, fmt.Errorf("invalid granularity: %s", granularity)
	}

	startBucket := bucketKey(start)
	totalCounts, err := s.bucketCountsFromStats(ctx, granularity, "", startBucket)
	if err != nil {
		return TimeSeries{}, err
	}
	searchCounts, err := s.bucketCountsFromStats(ctx, granularity, "/search", startBucket)
	if err != nil {
		return TimeSeries{}, err
	}

	labels := make([]string, 0, points)
	totalSeries := make([]int64, 0, points)
	searchSeries := make([]int64, 0, points)

	t := start
	for i := 0; i < points; i++ {
		key := bucketKey(t)
		labels = append(labels, labelFormat(t))
		totalSeries = append(totalSeries, totalCounts[key])
		searchSeries = append(searchSeries, searchCounts[key])
		t = step(t)
	}

	return TimeSeries{
		Granularity: granularity,
		Labels:      labels,
		Series: []TimeSeriesSeries{
			{Name: "All Requests", Data: totalSeries},
			{Name: "Search", Data: searchSeries},
		},
	}, nil
}

func (s *StatsService) bucketCountsFromStats(ctx context.Context, granularity, endpoint, startBucket string) (map[string]int64, error) {
	type row struct {
		Bucket string `gorm:"column:bucket"`
		Count  int64  `gorm:"column:count"`
	}

	var rows []row
	if err := s.db.WithContext(ctx).
		Model(&models.RequestStat{}).
		Select("bucket, count").
		Where("granularity = ? AND endpoint = ? AND bucket >= ?", granularity, endpoint, startBucket).
		Order("bucket").
		Scan(&rows).Error; err != nil {
		return nil, err
	}

	out := make(map[string]int64, len(rows))
	for _, r := range rows {
		out[r.Bucket] = r.Count
	}
	return out, nil
}

func (s *StatsService) RecordRequest(ctx context.Context, endpoint string, occurredAt time.Time) error {
	// Bucket in Beijing time, not in the server's local timezone
	// (UTC on the VPS): the instant is the same, only the wall-clock
	// bucket changes.
	t := occurredAt.In(s.loc)
	hour := time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, s.loc)
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, s.loc)
	month := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, s.loc)

	updatedAt := time.Now()

	if err := s.upsertIncrement(ctx, "hour", hour.Format("2006-01-02 15:00"), "", 1, updatedAt); err != nil {
		return err
	}
	if err := s.upsertIncrement(ctx, "day", day.Format("2006-01-02"), "", 1, updatedAt); err != nil {
		return err
	}
	if err := s.upsertIncrement(ctx, "month", month.Format("2006-01"), "", 1, updatedAt); err != nil {
		return err
	}

	if endpoint == "/search" {
		if err := s.upsertIncrement(ctx, "hour", hour.Format("2006-01-02 15:00"), "/search", 1, updatedAt); err != nil {
			return err
		}
		if err := s.upsertIncrement(ctx, "day", day.Format("2006-01-02"), "/search", 1, updatedAt); err != nil {
			return err
		}
		if err := s.upsertIncrement(ctx, "month", month.Format("2006-01"), "/search", 1, updatedAt); err != nil {
			return err
		}
	}

	return nil
}

func (s *StatsService) upsertIncrement(ctx context.Context, granularity, bucket, endpoint string, inc int64, updatedAt time.Time) error {
	stat := models.RequestStat{
		Granularity: granularity,
		Bucket:      bucket,
		Endpoint:    endpoint,
		Count:       inc,
		UpdatedAt:   updatedAt,
	}
	return s.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "granularity"}, {Name: "bucket"}, {Name: "endpoint"}},
		DoUpdates: clause.Assignments(map[string]any{
			"count":      gorm.Expr("count + ?", inc),
			"updated_at": updatedAt,
		}),
	}).Create(&stat).Error
}

// backfillSpecs aggregates request_logs into request_stats buckets.
// created_at is stored as a UTC instant (with a +00:00 offset), so the
// buckets are shifted by +8 hours into Beijing time instead of using
// SQLite's 'localtime' modifier, which follows the server timezone
// (UTC on the VPS) and put every bucket 8 hours behind Beijing.
func backfillSpecs() []struct {
	granularity string
	expr        string
} {
	return []struct {
		granularity string
		expr        string
	}{
		{granularity: "hour", expr: "strftime('%Y-%m-%d %H:00', created_at, '+8 hours')"},
		{granularity: "day", expr: "strftime('%Y-%m-%d', created_at, '+8 hours')"},
		{granularity: "month", expr: "strftime('%Y-%m', created_at, '+8 hours')"},
	}
}

type backfillRow struct {
	Bucket string `gorm:"column:bucket"`
	Count  int64  `gorm:"column:count"`
}

// buildStatsFromLogs inserts one request_stats row per (granularity,
// bucket, endpoint) aggregated from request_logs. It assumes the
// caller cleared the table (RebuildFromLogs) or it is empty
// (BackfillFromLogsIfEmpty); call it inside a transaction when the
// rebuild must be atomic.
func (s *StatsService) buildStatsFromLogs(ctx context.Context, tx *gorm.DB, updatedAt time.Time) error {
	for _, sp := range backfillSpecs() {
		var allRows []backfillRow
		if err := tx.WithContext(ctx).
			Model(&models.RequestLog{}).
			Select(sp.expr + " as bucket, COUNT(*) as count").
			Group("bucket").
			Order("bucket").
			Scan(&allRows).Error; err != nil {
			return err
		}

		var searchRows []backfillRow
		if err := tx.WithContext(ctx).
			Model(&models.RequestLog{}).
			Select(sp.expr+" as bucket, COUNT(*) as count").
			Where("endpoint = ?", "/search").
			Group("bucket").
			Order("bucket").
			Scan(&searchRows).Error; err != nil {
			return err
		}

		for _, endpointRows := range []struct {
			endpoint string
			rows     []backfillRow
		}{
			{endpoint: "", rows: allRows},
			{endpoint: "/search", rows: searchRows},
		} {
			if len(endpointRows.rows) == 0 {
				continue
			}
			stats := make([]models.RequestStat, 0, len(endpointRows.rows))
			for _, r := range endpointRows.rows {
				stats = append(stats, models.RequestStat{
					Granularity: sp.granularity,
					Bucket:      r.Bucket,
					Endpoint:    endpointRows.endpoint,
					Count:       r.Count,
					UpdatedAt:   updatedAt,
				})
			}
			if err := tx.WithContext(ctx).CreateInBatches(stats, 500).Error; err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *StatsService) BackfillFromLogsIfEmpty(ctx context.Context) error {
	var existing int64
	if err := s.db.WithContext(ctx).Model(&models.RequestStat{}).Count(&existing).Error; err != nil {
		return err
	}
	if existing > 0 {
		return nil
	}
	return s.buildStatsFromLogs(ctx, s.db, s.now())
}

// RebuildFromLogs deletes every request_stats row and rebuilds the
// hour/day/month buckets from request_logs in Beijing time. It returns
// the number of request_log rows the rebuild was based on.
func (s *StatsService) RebuildFromLogs(ctx context.Context) (int64, error) {
	var logCount int64
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.WithContext(ctx).Model(&models.RequestLog{}).Count(&logCount).Error; err != nil {
			return err
		}
		if err := tx.WithContext(ctx).Where("1 = 1").Delete(&models.RequestStat{}).Error; err != nil {
			return err
		}
		return s.buildStatsFromLogs(ctx, tx, s.now())
	})
	if err != nil {
		return 0, err
	}
	return logCount, nil
}

// statsTZMigratedSettingKey marks the one-time UTC -> Beijing rebuild
// of request_stats as done, so a restart does not rebuild it again.
const statsTZMigratedSettingKey = "stats_tz_migrated_v1"

// MigrateStatsToShanghai rebuilds request_stats from request_logs in
// Beijing time exactly once (guarded by a settings flag). Buckets
// written by the old binary are UTC; without this the chart would stay
// 8 hours behind for all history written before the fix, while new
// buckets would be Beijing time. Returns true when it rebuilt.
func (s *StatsService) MigrateStatsToShanghai(ctx context.Context, settings *SettingsService) (bool, error) {
	if settings == nil {
		return false, nil
	}
	_, ok, err := settings.Get(ctx, statsTZMigratedSettingKey)
	if err != nil {
		return false, err
	}
	if ok {
		return false, nil
	}
	if _, err := s.RebuildFromLogs(ctx); err != nil {
		return false, err
	}
	if err := settings.Set(ctx, statsTZMigratedSettingKey, "1"); err != nil {
		return false, err
	}
	return true, nil
}
