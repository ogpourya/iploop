package metrics

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/ogpourya/iploop/pkg/proxy"
	"github.com/ogpourya/iploop/pkg/server"
)

type Display struct {
	rotator *proxy.Rotator
	stats   *server.Stats
	out     io.Writer
	stop    chan struct{}
	once    sync.Once
}

func NewDisplay(rotator *proxy.Rotator, stats *server.Stats) *Display {
	return &Display{
		rotator: rotator,
		stats:   stats,
		out:     os.Stdout,
		stop:    make(chan struct{}),
	}
}

func (d *Display) Start() {
	go d.run()
}

func (d *Display) Stop() {
	d.once.Do(func() {
		close(d.stop)
	})
}

func (d *Display) run() {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	fmt.Fprint(d.out, "\033[?25l")
	defer fmt.Fprint(d.out, "\033[?25h\n")

	for {
		select {
		case <-d.stop:
			return
		case <-ticker.C:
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

	io.WriteString(d.out, line)
}
