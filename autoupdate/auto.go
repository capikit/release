package autoupdate

// Automatic updates. An administrator chooses "only notify" (the default) or
// "install automatically" on a schedule (a cron line in the server's local
// time). Once a minute the scheduler asks Decide whether to install now; when
// it says so, it takes exactly the path of the panel's Update button (Apply: a
// backup, then the request file the root updater acts on, which installs the
// verified GitHub release, waits for health and rolls back). Each release is
// tried at most once per scheduled run, and a release that failed is never
// tried again on its own: the administrator sees why and waits for the next
// release or updates by hand.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/capikit/release"
)

// The update modes.
const (
	ModeNotify = "notify" // say that a release exists; an administrator installs it
	ModeAuto   = "auto"   // install it on the schedule
)

// DefaultSchedule is when releases are installed when nothing else is chosen:
// every day at 04:00.
const DefaultSchedule = "0 4 * * *"

// autoWindow is how long after a scheduled time an attempt may still start,
// so a server that was restarting at that very minute does not skip the run.
const autoWindow = time.Hour

// The outcomes of an automatic attempt.
const (
	OutcomePending = "pending" // asked for; the updater has not reported yet
	OutcomeOK      = "ok"
	OutcomeFailed  = "failed"
)

// Parser reads a cron line of 5 fields the way the rest of the program does;
// nil reads the standard ones.
type Parser func(line string) (cron.Schedule, error)

// schedule reads a cron line of the 5 standard fields (minute hour
// day-of-month month day-of-week), in the server's local time.
func (parse Parser) schedule(line string) (cron.Schedule, error) {
	line = strings.TrimSpace(line)
	if len(strings.Fields(line)) != 5 {
		return nil, fmt.Errorf("%q is not a cron line: it needs 5 fields, minute hour day month weekday (for example \"0 4 * * 1\" is every Monday at 04:00)", line)
	}
	if strings.Contains(line, "TZ=") {
		return nil, fmt.Errorf("%q names a time zone: the times are in the one of the server", line)
	}
	if parse == nil {
		parse = cron.ParseStandard
	}
	s, err := parse(line)
	if err != nil {
		return nil, fmt.Errorf("%q is not a valid cron line: %v", line, err)
	}
	return s, nil
}

// AutoSettings is what the administrator chose.
type AutoSettings struct {
	Mode     string `json:"mode"`     // notify | auto
	Schedule string `json:"schedule"` // a cron line, 5 fields, server-local time
}

// Normalize fills the defaults and trims the values.
func (s AutoSettings) Normalize() AutoSettings {
	return AutoSettings{Mode: cmp.Or(strings.ToLower(strings.TrimSpace(s.Mode)), ModeNotify),
		Schedule: cmp.Or(strings.Join(strings.Fields(s.Schedule), " "), DefaultSchedule)}
}

// Validate checks the mode and the schedule. field is the one that is wrong.
func (s AutoSettings) Validate(parse Parser) (field string, err error) {
	if s.Mode != ModeNotify && s.Mode != ModeAuto {
		return "mode", fmt.Errorf("mode must be %q or %q", ModeNotify, ModeAuto)
	}
	if _, err := parse.schedule(s.Schedule); err != nil {
		return "schedule", err
	}
	return "", nil
}

// AutoAttempt is the last automatic update and how it ended.
type AutoAttempt struct {
	Version    string    `json:"version"`
	From       string    `json:"from"`
	At         time.Time `json:"at"`
	Outcome    string    `json:"outcome"` // pending | ok | failed
	Error      string    `json:"error,omitempty"`
	RolledBack bool      `json:"rolledBack,omitempty"`
	Backup     string    `json:"backup,omitempty"`
	EndedAt    time.Time `json:"endedAt,omitzero"`
}

// AutoInput is everything Decide looks at.
type AutoInput struct {
	Now      time.Time
	Parse    Parser
	Settings AutoSettings
	Current  string
	Latest   *release.Release
	CanApply bool         // installed as a service: the request file exists
	Pending  string       // a version already asked for and not yet installed
	Last     *AutoAttempt // the last automatic attempt, if any
}

// Why Decide says no (or yes).
const (
	SkipNotify     = "notify"      // the mode is "only notify"
	SkipNoService  = "no-service"  // not installed as a service
	SkipNotYet     = "not-yet"     // no scheduled time in the last hour
	SkipUpToDate   = "up-to-date"  // no newer release known
	SkipPending    = "pending"     // an update was already asked for
	SkipFailed     = "failed"      // this release failed before: not retried
	SkipTriedToday = "tried-today" // this release was already tried in this scheduled run
	SkipBusy       = "busy"        // another backup or update was under way
	Install        = "install"
)

// Decision is what to do this minute.
type Decision struct {
	Version string // the release to install; "" for nothing
	Reason  string
}

// windowStart is the latest scheduled time at or before now, when it is
// less than autoWindow ago; ok is false when there is none.
func windowStart(now time.Time, sched cron.Schedule) (start time.Time, ok bool) {
	// Next is strictly after its argument and works in whole seconds.
	t := sched.Next(now.Add(-autoWindow))
	if t.IsZero() || t.After(now) {
		return time.Time{}, false
	}
	for i := 0; i < 3600; i++ {
		n := sched.Next(t)
		if n.IsZero() || n.After(now) {
			break
		}
		t = n
	}
	return t, true
}

// Decide says whether to install a release now. It is pure: time, settings,
// the checker's view and the last attempt all come in.
func Decide(in AutoInput) Decision {
	set := in.Settings.Normalize()
	if set.Mode != ModeAuto {
		return Decision{Reason: SkipNotify}
	}
	if !in.CanApply {
		return Decision{Reason: SkipNoService}
	}
	sched, err := in.Parse.schedule(set.Schedule)
	if err != nil {
		return Decision{Reason: SkipNotYet}
	}
	start, due := windowStart(in.Now, sched)
	if !due {
		return Decision{Reason: SkipNotYet}
	}
	if in.Latest == nil || !release.Valid(in.Current) || release.Compare(in.Latest.Version, in.Current) <= 0 {
		return Decision{Reason: SkipUpToDate}
	}
	v := in.Latest.Version
	if in.Pending != "" {
		return Decision{Reason: SkipPending}
	}
	if l := in.Last; l != nil && l.Version == v {
		if l.Outcome == OutcomeFailed {
			return Decision{Reason: SkipFailed}
		}
		if !l.At.Before(start) {
			return Decision{Reason: SkipTriedToday}
		}
	}
	return Decision{Version: v, Reason: Install}
}

// ErrBusy is how Apply says another backup or update is under way: the
// attempt is not recorded and is tried again at the next tick.
var ErrBusy = errors.New("another backup or update is under way")

// Source is what the scheduler needs from the release checker.
type Source interface {
	Status(ctx context.Context, force bool) Status
}

// Auto runs automatic updates. Get and Set keep its settings and its last
// attempt (the instance settings in the database); Apply is the panel's
// update path; Audit records what happened.
type Auto struct {
	Source   Source
	Parse    Parser
	Defaults AutoSettings // from the configuration; used while nothing is stored
	Get      func(ctx context.Context, key string) (string, error)
	Set      func(ctx context.Context, key, value string) error
	Apply    func(ctx context.Context, version string) (backup string, err error)
	Audit    func(ctx context.Context, action, version string, details map[string]any)
	Now      func() time.Time

	mu        sync.Mutex
	refreshed time.Time // when the release list was last looked up at a scheduled time
}

// The instance settings Auto keeps.
const (
	SettingAuto        = "update.auto"
	SettingAutoAttempt = "update.auto.last"
)

func (a *Auto) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// Settings returns the settings in effect and where they come from:
// "panel" when an administrator chose them, "config" otherwise.
func (a *Auto) Settings(ctx context.Context) (AutoSettings, string) {
	if a.Get != nil {
		if raw, err := a.Get(ctx, SettingAuto); err == nil && raw != "" {
			var s AutoSettings
			if json.Unmarshal([]byte(raw), &s) == nil {
				s = s.Normalize()
				if _, err := s.Validate(a.Parse); err == nil {
					return s, "panel"
				}
			}
		}
	}
	d := a.Defaults.Normalize()
	if _, err := d.Validate(a.Parse); err != nil {
		d = AutoSettings{}.Normalize()
	}
	return d, "config"
}

// Configure stores the settings; they win over the configuration from now on.
func (a *Auto) Configure(ctx context.Context, s AutoSettings) (AutoSettings, error) {
	s = s.Normalize()
	if field, err := s.Validate(a.Parse); err != nil {
		return s, fmt.Errorf("%s: %w", field, err)
	}
	if a.Set == nil {
		return s, errors.New("the settings cannot be stored")
	}
	raw, _ := json.Marshal(s)
	return s, a.Set(ctx, SettingAuto, string(raw))
}

// Last returns the last automatic attempt, or nil.
func (a *Auto) Last(ctx context.Context) *AutoAttempt {
	if a.Get == nil {
		return nil
	}
	raw, err := a.Get(ctx, SettingAutoAttempt)
	if err != nil || raw == "" {
		return nil
	}
	var l AutoAttempt
	if json.Unmarshal([]byte(raw), &l) != nil || !release.Valid(l.Version) {
		return nil
	}
	return &l
}

func (a *Auto) save(ctx context.Context, l AutoAttempt) error {
	if a.Set == nil {
		return nil
	}
	raw, _ := json.Marshal(l)
	return a.Set(ctx, SettingAutoAttempt, string(raw))
}

func (a *Auto) audit(ctx context.Context, action, version string, details map[string]any) {
	if a.Audit != nil {
		a.Audit(ctx, action, version, details)
	}
}

// AutoStatus is what the panel shows.
type AutoStatus struct {
	AutoSettings
	Source      string       `json:"source"`                // panel | config
	Available   bool         `json:"available"`             // this server can install updates on its own
	Unavailable string       `json:"unavailable,omitempty"` // why not: no-service | checks-off
	Next        *time.Time   `json:"next,omitempty"`        // the next planned check
	Last        *AutoAttempt `json:"last,omitempty"`
}

// Status says what is set, whether it can work here and how the last
// automatic attempt ended.
func (a *Auto) Status(ctx context.Context) AutoStatus {
	set, src := a.Settings(ctx)
	st := AutoStatus{AutoSettings: set, Source: src, Last: a.Last(ctx)}
	if a.Source != nil && st.Last != nil && st.Last.Outcome == OutcomeFailed {
		// A failure of a release the server already runs (installed by hand
		// since, say) is over: the panel stops showing it. The audit log keeps it.
		if cur := a.Source.Status(ctx, false).Current; release.Valid(cur) && release.Compare(cur, st.Last.Version) >= 0 {
			st.Last = nil
		}
	}
	if a.Source == nil {
		st.Unavailable = "checks-off"
	} else if !a.Source.Status(ctx, false).CanApply {
		st.Unavailable = SkipNoService
	} else {
		st.Available = true
	}
	if st.Available && set.Mode == ModeAuto {
		now := a.now()
		if sched, err := a.Parse.schedule(set.Schedule); err == nil {
			next := sched.Next(now)
			if start, due := windowStart(now, sched); due && (st.Last == nil || st.Last.At.Before(start)) {
				next = now.Truncate(time.Minute).Add(time.Minute)
			}
			if !next.IsZero() {
				st.Next = &next
			}
		}
	}
	return st
}

// Run checks once a minute until ctx ends.
func (a *Auto) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		a.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick learns how a pending attempt ended and, when Decide says so, starts
// a new one.
func (a *Auto) Tick(ctx context.Context) Decision {
	if a.Source == nil || a.Apply == nil {
		return Decision{Reason: SkipNoService}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	last := a.reconcile(ctx)
	set, _ := a.Settings(ctx)
	now := a.now()
	st := a.Source.Status(ctx, false)
	in := AutoInput{Now: now, Parse: a.Parse, Settings: set, Current: st.Current, Latest: st.Latest,
		CanApply: st.CanApply, Pending: st.Pending, Last: last}
	// At a scheduled time the release list is looked up again once, so a
	// release published since the last check (twice a day) is not missed.
	if sched, err := a.Parse.schedule(set.Schedule); err == nil && set.Mode == ModeAuto && st.CanApply {
		if start, due := windowStart(now, sched); due && a.refreshed.Before(start) {
			a.refreshed = now
			st = a.Source.Status(ctx, true)
			in.Latest, in.Current, in.Pending = st.Latest, st.Current, st.Pending
		}
	}
	d := Decide(in)
	if d.Reason != Install {
		return d
	}
	attempt := AutoAttempt{Version: d.Version, From: st.Current, At: now, Outcome: OutcomePending}
	// recorded before asking: the server restarts while the update installs
	if err := a.save(ctx, attempt); err != nil {
		return Decision{Reason: "store: " + err.Error()}
	}
	a.audit(ctx, "instance.update.auto", d.Version, map[string]any{"from": st.Current})
	backup, err := a.Apply(ctx, d.Version)
	attempt.Backup = backup
	if errors.Is(err, ErrBusy) {
		// Another backup or update is under way (an administrator updating
		// by hand at the same time): this is not a failure of the release.
		// Put back what was there and look again next minute.
		if last != nil {
			_ = a.save(ctx, *last)
		} else if a.Set != nil {
			_ = a.Set(ctx, SettingAutoAttempt, "")
		}
		return Decision{Reason: SkipBusy}
	}
	if err != nil {
		attempt.Outcome, attempt.Error, attempt.EndedAt = OutcomeFailed, err.Error(), a.now()
		a.audit(ctx, "instance.update.auto.failed", d.Version, map[string]any{"from": st.Current, "error": err.Error()})
	}
	_ = a.save(ctx, attempt)
	return d
}

// reconcile turns a pending attempt into its outcome once the updater has
// reported (the result file beside the request) or the new version runs.
func (a *Auto) reconcile(ctx context.Context) *AutoAttempt {
	last := a.Last(ctx)
	if last == nil || last.Outcome != OutcomePending {
		return last
	}
	st := a.Source.Status(ctx, false)
	switch {
	case st.Last != nil && st.Last.Version == last.Version && !st.Last.At.Before(last.At.Add(-time.Minute)):
		last.EndedAt = st.Last.At
		if st.Last.OK {
			last.Outcome = OutcomeOK
		} else {
			last.Outcome, last.Error, last.RolledBack = OutcomeFailed, st.Last.Error, st.Last.RolledBack
		}
	case release.Valid(st.Current) && release.Compare(st.Current, last.Version) >= 0:
		last.Outcome, last.EndedAt = OutcomeOK, a.now()
	default:
		return last
	}
	if a.save(ctx, *last) == nil {
		details := map[string]any{"from": last.From, "outcome": last.Outcome}
		if last.Error != "" {
			details["error"] = last.Error
			details["rolledBack"] = last.RolledBack
		}
		action := "instance.update.auto.ok"
		if last.Outcome == OutcomeFailed {
			action = "instance.update.auto.failed"
		}
		a.audit(ctx, action, last.Version, details)
	}
	return last
}
