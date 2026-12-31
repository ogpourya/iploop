// Package proxy implements proxy rotation and types.
package proxy

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

var ErrAllProxiesDead = errors.New("all proxies are dead")

type RotationStrategy int

const (
	RotationRandom RotationStrategy = iota
	RotationSequential
)

func (s RotationStrategy) String() string {
	if s == RotationRandom {
		return "random"
	}
	return "sequential"
}

type Rotator struct {
	proxies     []*Proxy
	seen        map[string]bool
	active      map[*Proxy]struct{}
	strategy    RotationStrategy
	skipDead    bool
	mu          sync.Mutex
	requestsPer int
	current     *Proxy
	counter     int
	seqIndex    int
	shuffled    []*Proxy
	shuffleIdx  int
	poolCache   []*Proxy
	poolDirty   bool // set when membership/liveness changes; getPool rebuilds once
	lastBuild   time.Time
	reviveDelay atomic.Int64 // nanoseconds; see ReviveDelay
	aliveCount  int          // cached count of alive proxies, guarded by mu
}

func NewRotator(strategy RotationStrategy, skipDead bool, requestsPer int) *Rotator {
	r := &Rotator{
		proxies:     make([]*Proxy, 0, 64),
		seen:        make(map[string]bool),
		active:      make(map[*Proxy]struct{}),
		strategy:    strategy,
		skipDead:    skipDead,
		requestsPer: requestsPer,
		poolCache:   make([]*Proxy, 0, 64),
		poolDirty:   true,
	}
	// shortcut: fixed 60s revival for every deployment; tune via SetReviveDelay
	// if real-world flapping shows the interval is wrong.
	r.reviveDelay.Store(int64(time.Minute))
	return r
}

// ReviveDelay is how long a dead proxy stays ineligible before it is
// retried, and how long all-dead must hold before watchers give up.
func (r *Rotator) ReviveDelay() time.Duration {
	return time.Duration(r.reviveDelay.Load())
}

func (r *Rotator) SetReviveDelay(d time.Duration) {
	r.reviveDelay.Store(int64(d))
}

func (r *Rotator) AddProxy(p *Proxy) {
	key := p.key()
	r.mu.Lock()
	if r.seen[key] {
		r.mu.Unlock()
		return
	}
	r.seen[key] = true
	if r.active == nil {
		r.active = make(map[*Proxy]struct{})
	}
	r.active[p] = struct{}{}
	r.proxies = append(r.proxies, p)
	if p.IsAlive() {
		r.aliveCount++
	}
	r.invalidateLocked()
	r.mu.Unlock()
}

// invalidateLocked drops derived pool/shuffle state. Callers hold mu and
// have just changed membership or liveness; the next getPool rebuilds.
func (r *Rotator) invalidateLocked() {
	r.poolCache = r.poolCache[:0]
	r.poolDirty = true
	r.shuffled = nil
}

func (r *Rotator) Count() int {
	r.mu.Lock()
	n := len(r.proxies)
	r.mu.Unlock()
	return n
}

func (r *Rotator) AliveCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.aliveCount
}

func (r *Rotator) getPool() ([]*Proxy, error) {
	if !r.skipDead {
		return r.proxies, nil
	}
	// Rebuild when dirty, or when dead proxies may have crossed the revive
	// delay since the last build (eligibility changes with time alone).
	delay := r.ReviveDelay()
	if !r.poolDirty && time.Since(r.lastBuild) < delay {
		if len(r.poolCache) == 0 {
			return nil, ErrAllProxiesDead
		}
		return r.poolCache, nil
	}

	now := time.Now()
	r.poolCache = r.poolCache[:0]
	for _, p := range r.proxies {
		if p.eligible(now, delay) {
			r.poolCache = append(r.poolCache, p)
		}
	}
	r.poolDirty = false
	r.lastBuild = now
	r.shuffled = nil

	if len(r.poolCache) == 0 {
		return nil, ErrAllProxiesDead
	}
	return r.poolCache, nil
}

func (r *Rotator) Next() (*Proxy, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.proxies) == 0 {
		return nil, fmt.Errorf("no proxies available")
	}

	// Stay on current proxy if requested and it has not died since.
	if r.current != nil && r.current.eligible(time.Now(), r.ReviveDelay()) && (r.requestsPer == -1 || r.counter < r.requestsPer) {
		r.counter++
		return r.current, nil
	}

	pool, err := r.getPool()
	if err != nil {
		return nil, err
	}

	var proxy *Proxy

	switch r.strategy {
	case RotationSequential:
		r.seqIndex = r.seqIndex % len(pool)
		proxy = pool[r.seqIndex]
		r.seqIndex++

	case RotationRandom:
		needReshuffle := r.shuffled == nil || r.shuffleIdx >= len(r.shuffled)
		if r.skipDead && len(r.shuffled) != len(pool) {
			needReshuffle = true
		}
		if needReshuffle {
			if cap(r.shuffled) < len(pool) {
				r.shuffled = make([]*Proxy, len(pool))
			} else {
				r.shuffled = r.shuffled[:len(pool)]
			}
			copy(r.shuffled, pool)
			rand.Shuffle(len(r.shuffled), func(i, j int) {
				r.shuffled[i], r.shuffled[j] = r.shuffled[j], r.shuffled[i]
			})
			r.shuffleIdx = 0
		}
		proxy = r.shuffled[r.shuffleIdx]
		r.shuffleIdx++
	default:
		return nil, fmt.Errorf("unknown rotation strategy %d", r.strategy)
	}

	r.current = proxy
	r.counter = 1
	return proxy, nil
}

func (r *Rotator) MarkDead(p *Proxy) {
	r.mu.Lock()
	if _, ok := r.active[p]; !ok {
		r.mu.Unlock()
		return
	}
	wasAlive := p.IsAlive()
	p.MarkDead()
	// Only a real transition changes the derived pool; marking an
	// already-dead proxy dead again (every failed retry) must not force
	// an O(n) rebuild on the next request.
	if wasAlive {
		r.aliveCount--
	}
	if r.skipDead && wasAlive {
		r.invalidateLocked()
	}
	r.mu.Unlock()
}

func (r *Rotator) MarkAlive(p *Proxy) {
	r.mu.Lock()
	if _, ok := r.active[p]; !ok {
		r.mu.Unlock()
		return
	}
	wasDead := !p.IsAlive()
	p.MarkAlive()
	// Successful dials call this for every request; only a dead->alive
	// transition changes pool membership.
	if wasDead {
		r.aliveCount++
	}
	if r.skipDead && wasDead {
		r.invalidateLocked()
	}
	r.mu.Unlock()
}

// ReplaceAll swaps the proxy set in place, keeping stats/alive state for
// survivors (matched by address). Callers keep using the same Rotator.
func (r *Rotator) ReplaceAll(proxies []*Proxy) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old := make(map[string]*Proxy, len(r.proxies))
	for _, p := range r.proxies {
		old[p.key()] = p
	}
	r.seen = make(map[string]bool, len(proxies))
	r.proxies = r.proxies[:0]
	for _, p := range proxies {
		key := p.key()
		if r.seen[key] {
			continue
		}
		r.seen[key] = true
		if o, ok := old[key]; ok {
			p = o
		}
		r.proxies = append(r.proxies, p)
	}
	active := make(map[*Proxy]struct{}, len(r.proxies))
	count := 0
	for _, p := range r.proxies {
		active[p] = struct{}{}
		if p.IsAlive() {
			count++
		}
	}
	r.active = active
	r.aliveCount = count
	r.invalidateLocked()
	r.seqIndex = 0
	if r.current != nil && !r.seen[r.current.key()] {
		r.current = nil
		r.counter = 0
	}
}
