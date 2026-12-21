// SPDX-License-Identifier: MIT

package notifications

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewQuietHours_Validation(t *testing.T) {
	t.Parallel()

	invalidCases := []struct {
		name  string
		start int
		end   int
		tz    string
	}{
		{name: "negative start", start: -1, end: 8, tz: "UTC"},
		{name: "start > 23", start: 24, end: 8, tz: "UTC"},
		{name: "negative end", start: 22, end: -1, tz: "UTC"},
		{name: "end > 23", start: 22, end: 24, tz: "UTC"},
		{name: "invalid default timezone", start: 22, end: 8, tz: "Invalid/Zone"},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewQuietHours(tc.start, tc.end, tc.tz)
			assert.ErrorIs(t, err, ErrInvalidQuietHours)
		})
	}

	// Empty default timezone defaults to UTC
	qh, err := NewQuietHours(22, 8, "  ")
	require.NoError(t, err)
	assert.Equal(t, 22, qh.StartHour)
	assert.Equal(t, 8, qh.EndHour)
	assert.Equal(t, "UTC", qh.DefaultTimezone)

	// Valid IANA default timezone
	qhIST, err := NewQuietHours(22, 8, "Asia/Kolkata")
	require.NoError(t, err)
	assert.Equal(t, "Asia/Kolkata", qhIST.DefaultTimezone)
}

func TestQuietHours_OvernightWrapAround(t *testing.T) {
	t.Parallel()

	qh, err := NewQuietHours(22, 8, "UTC")
	require.NoError(t, err)

	// 2026-06-15 17:00 UTC == 2026-06-15 22:30 Asia/Kolkata (quiet evening -> next day 08:00 IST == 02:30 UTC)
	eveningUTC := time.Date(2026, 6, 15, 17, 0, 0, 0, time.UTC)
	assert.True(t, qh.IsQuiet(eveningUTC, "Asia/Kolkata"))
	expectedNextUTC := time.Date(2026, 6, 16, 2, 30, 0, 0, time.UTC)
	next := qh.NextAllowedTime(eveningUTC, "Asia/Kolkata")
	assert.Equal(t, expectedNextUTC, next)
	assert.Equal(t, time.UTC, next.Location())

	// 2026-06-15 20:15 UTC == 2026-06-16 01:45 Asia/Kolkata (quiet early morning -> same local day 08:00 IST == 02:30 UTC)
	earlyMorningUTC := time.Date(2026, 6, 15, 20, 15, 0, 0, time.UTC)
	assert.True(t, qh.IsQuiet(earlyMorningUTC, "Asia/Kolkata"))
	assert.Equal(t, expectedNextUTC, qh.NextAllowedTime(earlyMorningUTC, "Asia/Kolkata"))

	// Exact boundary at 08:00 IST (02:30 UTC) is NOT quiet -> returns now unchanged
	atEndBoundary := time.Date(2026, 6, 16, 2, 30, 0, 0, time.UTC)
	assert.False(t, qh.IsQuiet(atEndBoundary, "Asia/Kolkata"))
	assert.Equal(t, atEndBoundary, qh.NextAllowedTime(atEndBoundary, "Asia/Kolkata"))

	// Exact boundary at 22:00 IST (16:30 UTC) IS quiet
	atStartBoundary := time.Date(2026, 6, 15, 16, 30, 0, 0, time.UTC)
	assert.True(t, qh.IsQuiet(atStartBoundary, "Asia/Kolkata"))
	assert.Equal(t, expectedNextUTC, qh.NextAllowedTime(atStartBoundary, "Asia/Kolkata"))

	// Year rollover: Dec 31 23:30 UTC -> Jan 1 08:00 UTC
	nyeUTC := time.Date(2026, 12, 31, 23, 30, 0, 0, time.UTC)
	assert.True(t, qh.IsQuiet(nyeUTC, "UTC"))
	assert.Equal(t, time.Date(2027, 1, 1, 8, 0, 0, 0, time.UTC), qh.NextAllowedTime(nyeUTC, "UTC"))
}

func TestQuietHours_DaytimeWindowAndDST(t *testing.T) {
	t.Parallel()

	// Daytime quiet window 13:00..15:00 local time
	qh, err := NewQuietHours(13, 15, "America/New_York")
	require.NoError(t, err)

	// 2026-06-15 17:30 UTC == 13:30 EDT (UTC-4) -> ends at 15:00 EDT == 19:00 UTC
	insideUTC := time.Date(2026, 6, 15, 17, 30, 0, 0, time.UTC)
	assert.True(t, qh.IsQuiet(insideUTC, "America/New_York"))
	assert.Equal(t, time.Date(2026, 6, 15, 19, 0, 0, 0, time.UTC), qh.NextAllowedTime(insideUTC, "America/New_York"))

	// 2026-06-15 19:00 UTC == 15:00 EDT -> allowed
	outsideUTC := time.Date(2026, 6, 15, 19, 0, 0, 0, time.UTC)
	assert.False(t, qh.IsQuiet(outsideUTC, "America/New_York"))
	assert.Equal(t, outsideUTC, qh.NextAllowedTime(outsideUTC, "America/New_York"))

	// Overnight across US DST spring-forward (2026-03-07 23:00 EST [UTC-5] -> 2026-03-08 08:00 EDT [UTC-4])
	overnightNY, err := NewQuietHours(22, 8, "America/New_York")
	require.NoError(t, err)
	preDST := time.Date(2026, 3, 8, 4, 0, 0, 0, time.UTC) // 2026-03-07 23:00 EST
	assert.True(t, overnightNY.IsQuiet(preDST, "America/New_York"))
	assert.Equal(t, time.Date(2026, 3, 8, 12, 0, 0, 0, time.UTC), overnightNY.NextAllowedTime(preDST, "America/New_York"))

	// DST spring-forward gap where EndHour (02:00) does not exist in America/New_York (jumps 01:59:59 EST -> 03:00:00 EDT)
	gapEndNY, err := NewQuietHours(22, 2, "America/New_York")
	require.NoError(t, err)
	inGapHour := time.Date(2026, 3, 8, 6, 30, 0, 0, time.UTC) // 2026-03-08 01:30 EST
	assert.True(t, gapEndNY.IsQuiet(inGapHour, "America/New_York"))
	nextAfterGap := gapEndNY.NextAllowedTime(inGapHour, "America/New_York")
	assert.Equal(t, time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC), nextAfterGap) // 2026-03-08 03:00 EDT
	assert.True(t, nextAfterGap.After(inGapHour))
	assert.False(t, gapEndNY.IsQuiet(nextAfterGap, "America/New_York"))

	// DST spring-forward where the sole allowed hour (02:00..02:59) is completely skipped ([3, 2))
	skippedOnlyAllowed, err := NewQuietHours(3, 2, "America/New_York")
	require.NoError(t, err)
	nextAfterSkippedDay := skippedOnlyAllowed.NextAllowedTime(inGapHour, "America/New_York")
	assert.Equal(t, time.Date(2026, 3, 9, 6, 0, 0, 0, time.UTC), nextAfterSkippedDay) // 2026-03-09 02:00 EDT
	assert.True(t, nextAfterSkippedDay.After(inGapHour))
	assert.False(t, skippedOnlyAllowed.IsQuiet(nextAfterSkippedDay, "America/New_York"))

	// DST fall-back ambiguous hour (2026-11-01 01:00..01:59 happens twice in America/New_York)
	fallBackNY, err := NewQuietHours(1, 2, "America/New_York")
	require.NoError(t, err)
	firstAmbiguous := time.Date(2026, 11, 1, 5, 30, 0, 0, time.UTC)  // 01:30 EDT
	secondAmbiguous := time.Date(2026, 11, 1, 6, 30, 0, 0, time.UTC) // 01:30 EST
	expectedFallBackEnd := time.Date(2026, 11, 1, 7, 0, 0, 0, time.UTC)
	assert.True(t, fallBackNY.IsQuiet(firstAmbiguous, "America/New_York"))
	assert.True(t, fallBackNY.IsQuiet(secondAmbiguous, "America/New_York"))
	assert.Equal(t, expectedFallBackEnd, fallBackNY.NextAllowedTime(firstAmbiguous, "America/New_York"))
	assert.Equal(t, expectedFallBackEnd, fallBackNY.NextAllowedTime(secondAmbiguous, "America/New_York"))
}

func TestQuietHours_DisabledAndTimezoneFallback(t *testing.T) {
	t.Parallel()

	// StartHour == EndHour disables quiet hours
	disabled, err := NewQuietHours(9, 9, "UTC")
	require.NoError(t, err)
	sample := time.Date(2026, 6, 15, 9, 30, 0, 0, time.UTC)
	assert.False(t, disabled.IsQuiet(sample, "UTC"))
	assert.Equal(t, sample, disabled.NextAllowedTime(sample, "UTC"))

	// Invalid literal bounds also behave as disabled
	invalidLiteral := QuietHours{StartHour: -5, EndHour: 30}
	assert.False(t, invalidLiteral.IsQuiet(sample, "UTC"))
	assert.Equal(t, sample, invalidLiteral.NextAllowedTime(sample, "UTC"))

	// Fallback chain: invalid/empty tz -> DefaultTimezone
	qhWithDefault, err := NewQuietHours(22, 8, "Asia/Kolkata")
	require.NoError(t, err)
	// 17:00 UTC == 22:30 IST (quiet in DefaultTimezone, not quiet in UTC)
	at1700UTC := time.Date(2026, 6, 15, 17, 0, 0, 0, time.UTC)
	assert.True(t, qhWithDefault.IsQuiet(at1700UTC, ""))
	assert.True(t, qhWithDefault.IsQuiet(at1700UTC, "Not/A_Timezone"))
	assert.Equal(t, time.Date(2026, 6, 16, 2, 30, 0, 0, time.UTC), qhWithDefault.NextAllowedTime(at1700UTC, "Bad/TZ"))

	// Fallback chain: invalid tz AND invalid DefaultTimezone -> time.UTC
	literalBadDefault := QuietHours{StartHour: 22, EndHour: 8, DefaultTimezone: "Broken/TZ"}
	at2300UTC := time.Date(2026, 6, 15, 23, 0, 0, 0, time.UTC)
	assert.True(t, literalBadDefault.IsQuiet(at2300UTC, "Also/Broken"))
	assert.Equal(t, time.Date(2026, 6, 16, 8, 0, 0, 0, time.UTC), literalBadDefault.NextAllowedTime(at2300UTC, ""))

	// Struct literal (uncached defaultLoc) with valid DefaultTimezone still resolves via LoadLocation fallback
	literalValidDefault := QuietHours{StartHour: 22, EndHour: 8, DefaultTimezone: "Asia/Kolkata"}
	assert.True(t, literalValidDefault.IsQuiet(at1700UTC, ""))
	assert.Equal(t, time.Date(2026, 6, 16, 2, 30, 0, 0, time.UTC), literalValidDefault.NextAllowedTime(at1700UTC, ""))
}

func TestQuietHours_AK07_DSTSpringForwardRegressions(t *testing.T) {
	t.Parallel()

	// 1. Europe/London DST spring-forward on 2026-03-29 (00:59:59 GMT -> 02:00:00 BST, skipping 01:00..01:59).
	// Previously candidate.ZoneBounds() jumped 5,062 hours (~7 months) to October!
	londonOvernight, err := NewQuietHours(22, 1, "Europe/London")
	require.NoError(t, err)
	londonBeforeJump := time.Date(2026, 3, 29, 0, 30, 0, 0, time.UTC) // 00:30 GMT
	assert.True(t, londonOvernight.IsQuiet(londonBeforeJump, "Europe/London"))
	londonNext := londonOvernight.NextAllowedTime(londonBeforeJump, "Europe/London")
	assert.Equal(t, time.Date(2026, 3, 29, 1, 0, 0, 0, time.UTC), londonNext) // 02:00 BST (30m later!)
	assert.False(t, londonOvernight.IsQuiet(londonNext, "Europe/London"))

	// Europe/London when the sole allowed hour (01:00..01:59) is skipped -> next day's 01:00 BST (00:00 UTC)
	londonSoleAllowed, err := NewQuietHours(2, 1, "Europe/London")
	require.NoError(t, err)
	londonNextDay := londonSoleAllowed.NextAllowedTime(londonBeforeJump, "Europe/London")
	assert.Equal(t, time.Date(2026, 3, 30, 0, 0, 0, 0, time.UTC), londonNextDay) // 2026-03-30 01:00 BST
	assert.False(t, londonSoleAllowed.IsQuiet(londonNextDay, "Europe/London"))

	// 2. America/New_York DST spring-forward on 2026-03-08 (01:59:59 EST -> 03:00:00 EDT).
	// Previously [0, 2) or overnight [22, 2) at 23:30 jumped 45.5 hours or months!
	nyMorning, err := NewQuietHours(0, 2, "America/New_York")
	require.NoError(t, err)
	nyAt0030 := time.Date(2026, 3, 8, 5, 30, 0, 0, time.UTC) // 2026-03-08 00:30 EST
	assert.True(t, nyMorning.IsQuiet(nyAt0030, "America/New_York"))
	nyMorningNext := nyMorning.NextAllowedTime(nyAt0030, "America/New_York")
	assert.Equal(t, time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC), nyMorningNext) // 03:00 EDT (1.5h later!)
	assert.False(t, nyMorning.IsQuiet(nyMorningNext, "America/New_York"))

	nyOvernight, err := NewQuietHours(22, 2, "America/New_York")
	require.NoError(t, err)
	nyAt2330 := time.Date(2026, 3, 8, 4, 30, 0, 0, time.UTC) // 2026-03-07 23:30 EST
	assert.True(t, nyOvernight.IsQuiet(nyAt2330, "America/New_York"))
	nyOvernightNext := nyOvernight.NextAllowedTime(nyAt2330, "America/New_York")
	assert.Equal(t, time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC), nyOvernightNext) // 03:00 EDT (2.5h later!)
	assert.False(t, nyOvernight.IsQuiet(nyOvernightNext, "America/New_York"))

	// 3. Pacific/Chatham non-:00 DST spring-forward (2026-09-27 02:45 +12:45 -> 03:45 +13:45, which is 2026-09-26 14:00 UTC).
	chathamLoc, err := time.LoadLocation("Pacific/Chatham")
	require.NoError(t, err)
	chathamQH, err := NewQuietHours(2, 3, "Pacific/Chatham")
	require.NoError(t, err)
	// 2026-09-27 02:15 +12:45 == 2026-09-26 13:30 UTC; zone transitions at +30m (14:00 UTC -> 03:45 +13:45), before +45m local hour end!
	chathamBefore := time.Date(2026, 9, 26, 13, 30, 0, 0, time.UTC)
	assert.True(t, chathamQH.IsQuietIn(chathamBefore, chathamLoc))
	chathamNext := chathamQH.NextAllowedTimeIn(chathamBefore, chathamLoc)
	assert.Equal(t, time.Date(2026, 9, 26, 14, 0, 0, 0, time.UTC), chathamNext)
	assert.False(t, chathamQH.IsQuietIn(chathamNext, chathamLoc))
}
