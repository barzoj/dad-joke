package policyapply

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// errAppLockerCacheStale is returned when PolicyConverter runs but
// %windir%\System32\AppLocker\Exe.AppLocker mtime stays at or before the
// convert call start (issue #70: 8001 alone is not enforcement).
var errAppLockerCacheStale = errors.New("AppLocker Exe.AppLocker cache still stale after PolicyConverter")

const (
	appLockerConvertMaxTries  = 5
	appLockerConvertRetryWait = time.Second
)

// appIDConvertRunner runs AppId policy conversion until Exe.AppLocker is
// newer than the call start. Used by unit tests and by the Windows Host
// convert path (PowerShell Invoke-DadJokeAppIDPolicyConvert mirrors this).
type appIDConvertRunner struct {
	ConvertOnce  func(ctx context.Context) error
	CacheModTime func() (mtime time.Time, ok bool, err error)
	Sleep        func(ctx context.Context, d time.Duration) error
	Now          func() time.Time
	MaxTries     int
	RetryWait    time.Duration
}

func (r appIDConvertRunner) Run(ctx context.Context) error {
	if r.ConvertOnce == nil || r.CacheModTime == nil {
		return fmt.Errorf("appIDConvertRunner: ConvertOnce and CacheModTime required")
	}
	now := r.Now
	if now == nil {
		now = time.Now
	}
	sleep := r.Sleep
	if sleep == nil {
		sleep = func(ctx context.Context, d time.Duration) error {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
				return nil
			}
		}
	}
	tries := r.MaxTries
	if tries <= 0 {
		tries = appLockerConvertMaxTries
	}
	wait := r.RetryWait
	if wait <= 0 {
		wait = appLockerConvertRetryWait
	}

	start := now()
	var last error
	for attempt := 1; attempt <= tries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := r.ConvertOnce(ctx); err != nil {
			return err
		}
		mtime, ok, err := r.CacheModTime()
		if err != nil {
			return err
		}
		if ok && mtime.After(start) {
			return nil
		}
		last = fmt.Errorf("%w (attempt %d/%d started=%s)",
			errAppLockerCacheStale, attempt, tries, start.UTC().Format(time.RFC3339Nano))
		if attempt == tries {
			break
		}
		if err := sleep(ctx, wait); err != nil {
			return err
		}
	}
	return last
}
