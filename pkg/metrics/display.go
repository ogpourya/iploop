// Package metrics renders the terminal status display.
package metrics

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ogpourya/iploop/pkg/proxy"
	"github.com/ogpourya/iploop/pkg/server"
)

type Display struct {
	rotator *proxy.Rotator
	stats   *server.Stats
	out     io.Writer
	done    chan struct{}
}

func NewDisplay(rotator *proxy.Rotator, stats *server.Stats) *Display {
	return &Display{
		rotator: rotator,
		stats:   stats,
		out:     os.Stdout,
		done:    make(chan struct{}),
	}
}

func (d *Display) Start() {
	go d.run(context.Background())
}

func (d *Display) StartContext(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	go func() {
		defer close(d.done)
		d.run(ctx)
	}()
}

func (d *Display) Wait() {
	<-d.done
}

func (d *Display) run(ctx context.Context) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	fmt.Fprint(d.out, "\033[?25l")
	defer fmt.Fprint(d.out, "\033[?25h\n")

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			d.render()
		}
	}
}

func (d *Display) render() {
	total := d.stats.TotalRequests.Load()
	success := d.stats.SuccessRequests.Load()
	failed := d.stats.FailedRequests.Load()
	active := d.stats.ActiveConns.Load()
	alive := d.rotator.AliveCount()
	totalProxies := d.rotator.Count()

	line := fmt.Sprintf("\r\033[K[iploop] reqs:%d ok:%d fail:%d active:%d proxies:%d/%d",
		total, success, failed, active, alive, totalProxies)

	_, _ = io.WriteString(d.out, line)
}
