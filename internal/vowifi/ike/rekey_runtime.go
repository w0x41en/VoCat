package ike

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Rekey scheduling for an established session, ported from dev-legacy
// 7aff725. It runs only when the installed data plane can replace its SA pair
// in place (ChildSARekeyer); other data planes keep relying on the ePDG and
// are never torn down on a local timer.

const (
	defaultChildSALifetime = 50 * time.Minute
	defaultIKESALifetime   = 4 * time.Hour
)

var ErrChildSALifetimeExpired = errors.New("ike: CHILD_SA lifetime expired; reconnect required")

var errRekeyStopped = errors.New("ike: session closed during rekey")

// childRekeyAttempts bounds how often a rekey the peer deferred, or one that
// collided with a rekey the peer started, is tried again.
const (
	childRekeyAttempts   = 4
	childRekeyRetryDelay = 10 * time.Second
	childRekeyTimeout    = 2 * time.Minute
	ikeRekeyRetryDelay   = 30 * time.Minute
	// childRekeyRetryLater is how long a refused CHILD_SA rekey waits before
	// the next try. The SA in use keeps working; only the ePDG's own
	// lifetime ends it, and it then rekeys or deletes it itself.
	childRekeyRetryLater = 10 * time.Minute
)

// rekeyFatal reports whether a failed rekey leaves the tunnel unusable: the
// IKE SA stopped answering, or the data plane could not take a new SA pair
// the peer already switched to. A refusal leaves the SA in use intact.
func rekeyFatal(err error) bool {
	return errors.Is(err, errIKERequestTimeout) || errors.Is(err, errChildRekeyInstall)
}

func rekeyLifetime(configured, fallback time.Duration) time.Duration {
	switch {
	case configured < 0:
		return 0
	case configured == 0:
		return fallback
	default:
		return configured
	}
}

// startRekeyMonitor forwards data-plane failures and rekeys the CHILD_SA and
// the IKE SA when their lifetimes end. A zero lifetime disables that timer.
func (session *Session) startRekeyMonitor(childLifetime, ikeLifetime time.Duration) {
	if session == nil || session.children == nil {
		return
	}
	stop, done := make(chan struct{}), make(chan struct{})
	session.mu.Lock()
	session.failures = make(chan error, 1)
	session.monitorStop, session.monitorDone = stop, done
	session.mu.Unlock()
	var childFailures <-chan error
	if notifier, ok := session.child.(DataplaneFailureNotifier); ok {
		childFailures = notifier.Failures()
	}
	go func() {
		defer close(done)
		var childTimer, ikeTimer *time.Timer
		var childTimerC, ikeTimerC <-chan time.Time
		if childLifetime > 0 {
			childTimer = time.NewTimer(childLifetime)
			defer childTimer.Stop()
			childTimerC = childTimer.C
		}
		if ikeLifetime > 0 {
			ikeTimer = time.NewTimer(ikeLifetime)
			defer ikeTimer.Stop()
			ikeTimerC = ikeTimer.C
		}
		for {
			select {
			case err, ok := <-childFailures:
				if !ok {
					childFailures = nil
					continue
				}
				session.publishFailure(err)
				return
			case <-childTimerC:
				err := session.rekeyWithRetry(stop, session.children.rekey)
				switch {
				case err == nil:
					childTimer.Reset(childLifetime)
				case errors.Is(err, errRekeyStopped):
					return
				case rekeyFatal(err):
					session.publishFailure(fmt.Errorf("%w: rekey failed: %v", ErrChildSALifetimeExpired, err))
					return
				default:
					// Unlike legacy, dev never tore the tunnel down on a local
					// timer; a refused rekey must not start doing so.
					childTimer.Reset(childRekeyRetryLater)
				}
			case <-ikeTimerC:
				err := session.rekeyWithRetry(stop, session.children.rekeyIKE)
				switch {
				case err == nil:
					ikeTimer.Reset(ikeLifetime)
				case errors.Is(err, errRekeyStopped):
					return
				case rekeyFatal(err):
					// No answer at all means the IKE SA is gone, and the CHILD_SA
					// can no longer be rekeyed on it either.
					session.publishFailure(fmt.Errorf("ike: IKE SA rekey failed: %w", err))
					return
				default:
					// A refusal leaves the IKE SA in use intact; try again later.
					ikeTimer.Reset(ikeRekeyRetryDelay)
				}
			case <-stop:
				return
			}
		}
	}()
}

// rekeyWithRetry runs a CHILD_SA or IKE SA rekey, retrying while the peer
// asks to wait or is itself rekeying.
func (session *Session) rekeyWithRetry(stop <-chan struct{}, rekey func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), childRekeyTimeout)
	defer cancel()
	go func() {
		select {
		case <-stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	var err error
	for attempt := 1; attempt <= childRekeyAttempts; attempt++ {
		err = rekey(ctx)
		if err == nil {
			return nil
		}
		select {
		case <-stop:
			return errRekeyStopped
		default:
		}
		retryable := errors.Is(err, errChildRekeyTemporary) ||
			errors.Is(err, errChildRekeyInProgress) ||
			errors.Is(err, errIKERekeyTemporary)
		session.log("VoWiFi rekey attempt failed",
			"event", "ike_rekey_failed",
			"attempt", attempt,
			"retryable", retryable,
			"error", err.Error(),
		)
		if !retryable {
			return err
		}
		retry := time.NewTimer(childRekeyRetryDelay)
		select {
		case <-retry.C:
		case <-stop:
			retry.Stop()
			return errRekeyStopped
		case <-ctx.Done():
			retry.Stop()
			return err
		}
	}
	return err
}

func (session *Session) log(message string, attributes ...any) {
	if session == nil || session.logger == nil {
		return
	}
	name := ""
	if session.children != nil {
		name = session.children.name
	}
	session.logger.Info(message, append([]any{"category", "vowifi", "tunnel", name}, attributes...)...)
}

func (session *Session) publishFailure(err error) {
	if session == nil || err == nil {
		return
	}
	// The orchestrator records the cause only in its state; log it here so a
	// teardown can be explained from the journal.
	session.log("VoWiFi tunnel runtime failure",
		"event", "ike_runtime_failure",
		"error", err.Error(),
	)
	select {
	case session.failures <- err:
	default:
	}
}

// stopRekeyMonitor ends the monitor and waits for an in-flight rekey to stop.
func (session *Session) stopRekeyMonitor() {
	session.mu.Lock()
	stop, done := session.monitorStop, session.monitorDone
	session.monitorStop, session.monitorDone = nil, nil
	session.mu.Unlock()
	if stop != nil {
		close(stop)
		if done != nil {
			<-done
		}
	}
}
