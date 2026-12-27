package browser

import (
	"crypto/sha256"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

// renewalGrace is how long a renewal answers the requests still carrying the session it replaced.
// It is counted from the start of the renewal, so it has to outlast a slow provider and leave the
// requests already on their way the time to arrive.
const renewalGrace = time.Minute

// renewals has a refresh token spent once, whatever the number of requests presenting it.
//
// A page asks for several things at once, and they all leave with the same cookie. When the access
// token is spent by then, each of them comes to renew it: a provider rotating its refresh tokens
// honours the first and refuses the others, and a refusal clears the cookie the first just renewed.
// The visitor would be signed out by their own page. Sharing one renewal is what prevents it.
//
// It lives in this process: two instances behind a load balancer do not share their renewals.
type renewals struct {
	mu      sync.Mutex
	entries map[[sha256.Size]byte]*renewal
}

// renewal is one refresh token being spent, or just spent.
type renewal struct {
	spend func() (*oauth2.Token, error)
	until time.Time
}

func newRenewals() *renewals {
	return &renewals{entries: make(map[[sha256.Size]byte]*renewal)}
}

// share spends the refresh token, or waits for the renewal already spending it and returns its
// outcome. A failure is handed to the requests waiting for it and then forgotten, so that a
// provider that was briefly out of reach is asked again by the next one.
func (r *renewals) share(refreshToken string, spend func() (*oauth2.Token, error)) (*oauth2.Token, error) {
	key := sha256.Sum256([]byte(refreshToken))
	shared := r.join(key, spend)

	renewed, err := shared.spend()
	if err != nil {
		r.forget(key, shared)

		return nil, err
	}

	return renewed, nil
}

// join returns the renewal of that key, started with spend when there is none.
func (r *renewals) join(key [sha256.Size]byte, spend func() (*oauth2.Token, error)) *renewal {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	for other, entry := range r.entries {
		if !now.Before(entry.until) {
			delete(r.entries, other)
		}
	}

	if found, ok := r.entries[key]; ok {
		return found
	}

	started := &renewal{spend: sync.OnceValues(spend), until: now.Add(renewalGrace)}
	r.entries[key] = started

	return started
}

// forget drops a renewal that failed, unless another one took its place meanwhile.
func (r *renewals) forget(key [sha256.Size]byte, failed *renewal) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.entries[key] == failed {
		delete(r.entries, key)
	}
}
