package module

import (
	"context"
	"time"

	"csn-vigil/internal/todo"
)

// RateLimiter is a token bucket. It is safe for concurrent use.
//
// golang.org/x/time/rate does the same job. This one is small enough to write
// without the dependency.
//
// TODO: add a mutex, the token count, and the time of the last refill.
type RateLimiter struct{}

// NewRateLimiter returns a full bucket that holds burst tokens and gains one per
// interval. crt.sh uses 2s and 1. now is the clock (time.Now outside of tests).
//
// Spec: docs/architecture.md section 4.1.
func NewRateLimiter(interval time.Duration, burst int, now func() time.Time) *RateLimiter {
	panic(todo.NotImplemented("module.NewRateLimiter"))
}

// Allow takes a token if there is one.
//
// TODO: refill from the time that has passed. Never go above burst.
func (l *RateLimiter) Allow() bool {
	panic(todo.NotImplemented("module.RateLimiter.Allow"))
}

// Wait blocks until it gets a token, or returns ctx.Err().
//
// TODO: sleep on a timer in a select with ctx.Done(). Do not hold the mutex while
// sleeping.
func (l *RateLimiter) Wait(ctx context.Context) error {
	panic(todo.NotImplemented("module.RateLimiter.Wait"))
}
