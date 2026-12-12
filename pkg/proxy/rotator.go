package proxy

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"
)

// shortcut: a dead proxy becomes eligible again after this long; raise/lower
// here if real-world flapping shows the interval is wrong.
var reviveDelay = time.Minute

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

func ParseRotationStrategy(s string) RotationStrategy {
	if s == "sequential" || s == "seq" {
		return RotationSequential
	}
	return RotationRandom
}

type Rotator struct {
	proxies     []*Proxy
	seen        map[string]bool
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
}

func NewRotator(strategy RotationStrategy, skipDead bool, requestsPer int) *Rotator {
	return &Rotator{
		proxies:     make([]*Proxy, 0, 64),
		seen:        make(map[string]bool),
		strategy:    strategy,
		skipDead:    skipDead,
		requestsPer: requestsPer,
		poolCache:   make([]*Proxy, 0, 64),
		poolDirty:   true,
	}
}

func (r *Rotator) AddProxy(p *Proxy) {
	key := p.key()
	r.mu.Lock()
	if r.seen[key] {
		r.mu.Unlock()
		return
	}
	r.seen[key] = true
	r.proxies = append(r.proxies, p)
	r.poolCache = r.poolCache[:0]
	r.poolDirty = true
	r.shuffled = nil
	r.mu.Unlock()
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
	count := 0
	for _, p := range r.proxies {
		if p.IsAlive() {
			count++
		}
	}
	return count
}

func (r *Rotator) getPool() ([]*Proxy, error) {
	if !r.skipDead {
		return r.proxies, nil
	}
	// Rebuild when dirty, or when dead proxies may have crossed the revive
	// delay since the last build (eligibility changes with time alone).
	if !r.poolDirty && time.Since(r.lastBuild) < reviveDelay {
		return r.poolCache, nil
	}

	now := time.Now()
	r.poolCache = r.poolCache[:0]
	for _, p := range r.proxies {
		if p.eligible(now) {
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
	if r.current != nil && r.current.eligible(time.Now()) && (r.requestsPer == -1 || r.counter < r.requestsPer) {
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
	}

	r.current = proxy
	r.counter = 1
	return proxy, nil
}

func (r *Rotator) MarkDead(p *Proxy) {
	r.mu.Lock()
	p.MarkDead()
	if r.skipDead {
		r.shuffled = nil
		r.poolCache = r.poolCache[:0]
		r.poolDirty = true
	}
	r.mu.Unlock()
}

func (r *Rotator) MarkAlive(p *Proxy) {
	r.mu.Lock()
	p.MarkAlive()
	if r.skipDead {
		r.shuffled = nil
		r.poolCache = r.poolCache[:0]
		r.poolDirty = true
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
	r.poolCache = r.poolCache[:0]
	r.poolDirty = true
	r.shuffled = nil
	r.seqIndex = 0
	if r.current != nil && !r.seen[r.current.key()] {
		r.current = nil
		r.counter = 0
	}
}
