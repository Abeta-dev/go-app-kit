// SPDX-License-Identifier: MIT

package notifications

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrInvalidQuietHours is returned when QuietHours bounds are outside 0..23
// or DefaultTimezone is non-empty and not a valid IANA timezone identifier.
var ErrInvalidQuietHours = errors.New("notifications: invalid quiet hours configuration")

// QuietHours defines a recipient-local quiet window [StartHour, EndHour) in hours 0..23.
// Both daytime windows (e.g., 13..15) and overnight wrap-around windows (e.g., 22..8) are supported.
// When StartHour == EndHour, quiet hours are disabled.
type QuietHours struct {
	StartHour       int
	EndHour         int
	DefaultTimezone string
	defaultLoc      *time.Location
}

// NewQuietHours validates and constructs a QuietHours policy.
// StartHour and EndHour must be in [0, 23]. DefaultTimezone, when non-empty,
// must be a valid IANA timezone identifier (e.g., "Asia/Kolkata", "America/New_York");
// when empty, DefaultTimezone defaults to "UTC".
func NewQuietHours(startHour, endHour int, defaultTimezone string) (QuietHours, error) {
	if !isValidQuietHour(startHour) || !isValidQuietHour(endHour) {
		return QuietHours{}, fmt.Errorf("%w: hours must be within 0..23 (got %d..%d)", ErrInvalidQuietHours, startHour, endHour)
	}

	tz := strings.TrimSpace(defaultTimezone)
	loc := time.UTC
	if tz == "" {
		tz = "UTC"
	} else {
		loaded, err := time.LoadLocation(tz)
		if err != nil {
			return QuietHours{}, fmt.Errorf("%w: invalid default timezone %q", ErrInvalidQuietHours, tz)
		}
		loc = loaded
	}

	return QuietHours{
		StartHour:       startHour,
		EndHour:         endHour,
		DefaultTimezone: tz,
		defaultLoc:      loc,
	}, nil
}

func isValidQuietHour(hour int) bool {
	return hour >= 0 && hour <= 23
}

func (q QuietHours) isActive() bool {
	return isValidQuietHour(q.StartHour) && isValidQuietHour(q.EndHour) && q.StartHour != q.EndHour
}

func (q QuietHours) resolveDefaultLocation() *time.Location {
	def := strings.TrimSpace(q.DefaultTimezone)
	if q.defaultLoc != nil && (def == "" || def == q.defaultLoc.String()) {
		return q.defaultLoc
	}
	if def != "" {
		if loc, err := time.LoadLocation(def); err == nil {
			return loc
		}
	}
	return time.UTC
}

func (q QuietHours) resolveLocation(tz string) *time.Location {
	if clean := strings.TrimSpace(tz); clean != "" {
		if q.defaultLoc != nil && clean == q.defaultLoc.String() {
			return q.defaultLoc
		}
		if loc, err := time.LoadLocation(clean); err == nil {
			return loc
		}
	}
	return q.resolveDefaultLocation()
}

func (q QuietHours) isLocalHourQuiet(hour int) bool {
	if q.StartHour < q.EndHour {
		return hour >= q.StartHour && hour < q.EndHour
	}
	return hour >= q.StartHour || hour < q.EndHour
}

// IsQuiet reports whether now falls within the recipient's local quiet window.
// Invalid or empty tz values fall back to DefaultTimezone and then time.UTC.
func (q QuietHours) IsQuiet(now time.Time, tz string) bool {
	return q.IsQuietIn(now, q.resolveLocation(tz))
}

// IsQuietIn reports whether now falls within the quiet window evaluated in loc
// without re-parsing IANA timezone names on every call. When loc is nil, it falls
// back to DefaultTimezone and then time.UTC.
func (q QuietHours) IsQuietIn(now time.Time, loc *time.Location) bool {
	if !q.isActive() {
		return false
	}
	if loc == nil {
		loc = q.resolveLocation("")
	}
	return q.isLocalHourQuiet(now.In(loc).Hour())
}

// NextAllowedTime returns now unchanged when now is outside quiet hours.
// When now falls inside quiet hours, it returns the exact UTC instant when
// quiet hours end (EndHour:00:00) in the recipient's resolved IANA timezone.
// Across DST spring-forward transitions where EndHour:00 does not exist in
// local wall-clock time, it advances to the exact transition instant (or the
// next day's EndHour:00 when the entire allowed window is skipped).
func (q QuietHours) NextAllowedTime(now time.Time, tz string) time.Time {
	return q.NextAllowedTimeIn(now, q.resolveLocation(tz))
}

// NextAllowedTimeIn returns now unchanged when now is outside quiet hours in loc.
// When now falls inside quiet hours, it returns the exact UTC instant when quiet
// hours end in loc (handling overnight wrap-around and DST transitions cleanly).
// When loc is nil, it falls back to DefaultTimezone and then time.UTC.
func (q QuietHours) NextAllowedTimeIn(now time.Time, loc *time.Location) time.Time {
	if !q.isActive() {
		return now
	}
	if loc == nil {
		loc = q.resolveLocation("")
	}
	local := now.In(loc)
	hour := local.Hour()
	if !q.isLocalHourQuiet(hour) {
		return now
	}

	year, month, day := local.Date()
	if q.StartHour > q.EndHour && hour >= q.StartHour {
		day++
	}
	candidate := time.Date(year, month, day, q.EndHour, 0, 0, 0, loc)
	if !candidate.After(now) || q.isLocalHourQuiet(candidate.Hour()) {
		if _, zoneEnd := candidate.ZoneBounds(); !zoneEnd.IsZero() {
			candidate = zoneEnd.In(loc)
		}
		if q.isLocalHourQuiet(candidate.Hour()) {
			candidate = time.Date(year, month, day+1, q.EndHour, 0, 0, 0, loc)
		}
	}
	return candidate.UTC()
}
