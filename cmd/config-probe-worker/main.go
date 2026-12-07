// The privileged supervisor only accepts jobs from a protected local Unix
// socket. Untrusted configuration execution belongs exclusively to the sandbox.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/native"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/probe"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/resources"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/worker"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type client struct {
	http            *http.Client
	prefix, version string
	prepare         func([]byte) probe.Plan
	poll            *worker.PollGate
}

type apiStatusError int

func (s apiStatusError) Error() string { return fmt.Sprintf("api_status_%d", int(s)) }

func (c client) call(ctx context.Context, path string, in, out any) error {
	b, e := json.Marshal(in)
	if e != nil {
		return e
	}
	req, e := http.NewRequestWithContext(ctx, "POST", "http://unix"+c.prefix+path, bytes.NewReader(b))
	if e != nil {
		return e
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := c.http.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return apiStatusError(res.StatusCode)
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(out)
	}
	return nil
}

func (c client) Claim(ctx context.Context) (*probe.Job, error) {
	if c.poll != nil && !c.poll.Wait(ctx) {
		return nil, nil
	}
	var j *probe.Job
	e := c.call(ctx, "/claim", nil, &j)
	if c.poll != nil {
		c.poll.Finish(time.Now(), e == nil && j != nil)
	}
	return j, e
}

type reservationDriver interface {
	Try(int64) (func(), bool)
}

type admittedQueue struct {
	client
	slot, maximum int
	governor      *resources.Controller
	budget        reservationDriver
	release       func()
	active        *atomic.Int32
	metrics       *admissionMetrics
	claimStarted  time.Time
	retryAfter    time.Duration // owned by this slot's RunSlot goroutine
}

func (q *admittedQueue) RetryAfter() time.Duration { return q.retryAfter }

type admissionMetrics struct {
	capacityDenied, memoryDenied, emptyClaims, claimErrors, granted atomic.Uint64
}

func (q *admittedQueue) Claim(ctx context.Context) (*probe.Job, error) {
	q.retryAfter = 0
	capacity := q.governor.Capacity(q.maximum, time.Now())
	if q.slot > capacity {
		q.retryAfter = 250 * time.Millisecond
		if q.metrics != nil {
			q.metrics.capacityDenied.Add(1)
		}
		return nil, nil
	}
	var j *probe.Job
	retryDelay := time.Second
	if q.poll != nil {
		if !q.poll.Wait(ctx) {
			q.retryAfter = 100 * time.Millisecond
			return nil, nil
		}
		defer func() {
			if j != nil {
				retryDelay = 0
			}
			q.poll.FinishAfter(time.Now(), retryDelay)
		}()
	}
	// Idle/waiting slots must not reserve memory or scan shared permits.
	release := func() {}
	if q.budget != nil {
		var ok bool
		// Measured conversion sandbox groups remain well below this
		// reservation; the 2 GiB service cgroup and host budget still
		// independently cap actual parallel memory use.
		probeBytes := int64(256 * 1024 * 1024)
		priority, shared := q.budget.(interface{ TryProbe(int64) (func(), bool) })
		if shared {
			release, ok = priority.TryProbe(probeBytes)
		} else {
			release, ok = q.budget.Try(probeBytes)
		}
		if !ok {
			if q.metrics != nil {
				q.metrics.memoryDenied.Add(1)
			}
			// Resource admission failure is not an empty conversion queue.
			// Retry shortly after another sandbox releases its permit.
			retryDelay = 100 * time.Millisecond
			q.retryAfter = retryDelay
			return nil, nil
		}
	}
	q.claimStarted = time.Now()
	e := q.client.call(ctx, "/claim", nil, &j)
	if q.metrics != nil {
		switch {
		case e != nil:
			q.metrics.claimErrors.Add(1)
		case j == nil:
			q.metrics.emptyClaims.Add(1)
		default:
			q.metrics.granted.Add(1)
		}
	}
	if e != nil || j == nil {
		release()
		j = nil
		return nil, e
	}
	if q.active != nil {
		q.active.Add(1)
		q.release = func() { release(); q.active.Add(-1) }
	} else {
		q.release = release
	}
	return j, e
}

type helperResult struct {
	probe.Attempt
	Attempts       []probe.Attempt `json:"attempts"`
	CleanupReceipt string          `json:"cleanup_receipt"`
}

// The panel grants two minutes at claim/renewal. Use the local request start
// and keep ten seconds of margin, including time spent reading the response.
const usableProbeLease = 110 * time.Second

func (c client) leaseContext(parent context.Context, claimed time.Time, job probe.Job) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	expires := claimed.Add(usableProbeLease)
	if !time.Now().Before(expires) {
		cancel()
		return ctx, cancel
	}
	claim := probe.Job{Hash: job.Hash, Identity: job.Identity, Revision: job.Revision, Token: job.Token}
	go func() {
		defer cancel()
		delay := 20 * time.Second
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(min(delay, time.Until(expires))):
			}
			started := time.Now()
			if !started.Before(expires) {
				return
			}
			callCtx, stop := context.WithTimeout(ctx, min(10*time.Second, expires.Sub(started)))
			err := c.call(callCtx, "/renew", claim, nil)
			stop()
			if err == nil {
				expires = started.Add(usableProbeLease)
				delay = 20 * time.Second
				continue
			}
			if errors.Is(err, apiStatusError(http.StatusConflict)) || errors.Is(err, apiStatusError(http.StatusUnprocessableEntity)) {
				return
			}
			delay = 2 * time.Second
		}
	}()
	return ctx, cancel
}

func execute(ctx context.Context, c client, helper, core string, slot int, j probe.Job, claimed time.Time) {
	ctx, stopLease := c.leaseContext(ctx, claimed, j)
	defer stopLease()
	if ctx.Err() != nil {
		return
	}
	p := c.prepare(j.Raw)
	code := p.Code
	if repair.Digest(j.Raw) != j.Hash {
		code = "original_blob_unavailable"
		p.Candidates = nil
	}
	if j.Issue != "" {
		code = j.Issue
		p.Candidates = nil
	}
	if p.Kind == "" {
		p.Kind = j.Kind
	}
	p.Code = code
	r := probe.Result{Identity: j.Identity, Hash: j.Hash, Token: j.Token, Revision: j.Revision, Version: c.version, CoreSHA256: probe.CoreSHA256, Attempt: probe.Attempt{SHA256: j.Hash, Rule: "preparation", Core: "not_run", Connection: "not_run", Code: code}}
	if len(p.Candidates) > 0 {
		deadline := time.Duration(len(p.Candidates)*(155+3*j.Settings.TimeoutSeconds)) * time.Second
		jobCtx, cancel := context.WithTimeout(ctx, deadline)
		defer cancel()
		challenge := rand.Text()
		input, _ := json.Marshal(map[string]any{"plan": p, "timeout": j.Settings.TimeoutSeconds, "cleanup_challenge": challenge})
		runID := repair.Digest([]byte(j.Token))[:6]
		command := exec.CommandContext(jobCtx, "/usr/bin/python3", helper, "--core", core, "--slot", fmt.Sprint(slot), "--run-id", runID)
		command.Stdin = bytes.NewReader(input)
		command.WaitDelay = 5 * time.Second
		var out bytes.Buffer
		command.Stdout = &out
		command.Stderr = io.Discard
		e := command.Run()
		var h helperResult
		validReply := e == nil && json.Unmarshal(out.Bytes(), &h) == nil && h.Code != ""
		if validReply {
			r.Attempt = h.Attempt
			if r.Engine == "sing-box" {
				r.CoreSHA256 = native.NativeSHA
			}
			r.Attempts = h.Attempts
			for _, candidate := range p.Candidates {
				if candidate.SHA256 == h.SHA256 {
					r.Candidate = candidate.Config
					break
				}
			}
		} else {
			r.Core = "blocked"
			r.Code = "probe_infrastructure_error"
			if errors.Is(jobCtx.Err(), context.DeadlineExceeded) {
				r.Code = "probe_job_timeout"
			}
		}
		// Only the trusted supervisor can confirm that this exact run left no
		// resources. Legacy, interrupted, or incomplete cleanups get a fresh sweep.
		if !validReply || jobCtx.Err() != nil || h.CleanupReceipt != fmt.Sprintf("%s:crw%s%x", challenge, runID, 8192+slot) {
			cleanCtx, stop := context.WithTimeout(context.Background(), 20*time.Second)
			cleanup := exec.CommandContext(cleanCtx, "/usr/bin/python3", helper, "--cleanup-slot", fmt.Sprint(slot), "--cleanup-run", runID)
			cleanup.Stdout = io.Discard
			cleanup.Stderr = io.Discard
			_ = cleanup.Run()
			stop()
		}
	}
	c.complete(ctx, r)
}

func (c client) complete(ctx context.Context, r probe.Result) {
	completeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for attempt := 0; attempt < 3 && completeCtx.Err() == nil; attempt++ {
		e := c.call(completeCtx, "/complete", r, nil)
		if e == nil {
			return
		}
		if errors.Is(e, apiStatusError(http.StatusConflict)) || errors.Is(e, apiStatusError(http.StatusUnprocessableEntity)) {
			log.Printf("probe completion rejected: %v", e)
			return
		}
		if completeCtx.Err() != nil {
			return
		}
		log.Printf("probe completion deferred: %v", e)
		select {
		case <-completeCtx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

type laneSettings struct {
	prefix, helper, lock string
	slots                int
}

func settingsForLane(name string) (laneSettings, error) {
	switch name {
	case "conversion":
		return laneSettings{"", "probe-one.py", "/run/config-repair-prober.lock", 20}, nil
	default:
		return laneSettings{}, errors.New("unknown probe lane")
	}
}

func supportedSlotCapacity(out []byte, required int) bool {
	if len(out) > 16 || required < 1 {
		return false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	return err == nil && n >= required && n <= 64
}

func run() error {
	lane := flag.String("lane", "conversion", "conversion queue")
	socket := flag.String("socket", "/var/lib/config-repair/probe.sock", "protected Unix queue socket")
	helper := flag.String("helper", "", "trusted sandbox driver")
	core := flag.String("core", "/opt/config-repair/core-26.11.9/xray", "pinned core")
	lockPath := flag.String("lock-file", "", "supervisor instance lock")
	flag.Parse()
	config, e := settingsForLane(*lane)
	if e != nil {
		return e
	}
	if *helper == "" {
		*helper = "/opt/config-repair/current/scripts/" + config.helper
	}
	if *lockPath == "" {
		*lockPath = config.lock
	}
	if os.Geteuid() != 0 {
		return errors.New("privileged sandbox supervisor required")
	}
	lock, e := os.OpenFile(*lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return errors.New("probe supervisor already running")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	c := client{prefix: config.prefix, http: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", *socket)
	}}, Timeout: 30 * time.Second}, version: convert.Version, prepare: convert.Prepare, poll: &worker.PollGate{}}
	slots := config.slots
	interval := 100 * time.Millisecond
	maximumPoll := 2 * time.Second
	var governor resources.Controller
	// Conversion executes network-bound TLS/HTTP probes.
	// Preserve the shared memory and I/O guard while avoiding excessive
	// throttling from CPU PSI generated by unrelated runnable tasks.
	governor.Policy = resources.NetworkProbes{}
	// Network probes are I/O bound: restore admission within seconds after
	// transient PSI clears, while retaining immediate memory/IO cutoffs.
	governor.RecoveryInterval = 3 * time.Second

	status := func(state, code string, active int) {
		sc, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_ = c.call(sc, "/status", probe.WorkerStatus{Status: state, Code: code, Version: c.version, Active: active}, nil)
	}
	// Verify the actual Python sandbox's slot namespace/cleanup contract before
	// granting any work. A Go/Python mismatch is an infrastructure failure,
	// never evidence that a configuration itself is broken.
	slotCtx, slotCancel := context.WithTimeout(ctx, 6*time.Second)
	slotOut, slotErr := exec.CommandContext(slotCtx, "/usr/bin/python3", *helper, "--supported-slots").Output()
	slotCancel()
	if slotErr != nil || !supportedSlotCapacity(slotOut, slots) {
		status("blocked", "probe_slot_contract_mismatch", 0)
		return errors.New("probe_slot_contract_mismatch")
	}
	cleanCtx, cleanCancel := context.WithTimeout(ctx, 30*time.Second)
	clean := exec.CommandContext(cleanCtx, "/usr/bin/python3", *helper, "--cleanup")
	e = clean.Run()
	cleanCancel()
	if e != nil {
		return errors.New("probe_cleanup_failed")
	}
	status("starting", "sandbox_preflight", 0)
	checkCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	check := exec.CommandContext(checkCtx, "/usr/bin/python3", *helper, "--core", *core, "--self-test")
	e = check.Run()
	cancel()
	if e != nil {
		status("blocked", "sandbox_preflight_failed", 0)
		return errors.New("sandbox_preflight_failed")
	}
	var active atomic.Int32
	var metrics admissionMetrics
	var wg sync.WaitGroup
	for slot := 1; slot <= slots; slot++ {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			q := &admittedQueue{client: c, slot: slot, maximum: slots, governor: &governor, active: &active, metrics: &metrics, budget: resources.Budget{Directory: os.Getenv("CONFIG_REPAIR_RESOURCE_DIR")}}
			defer func() {
				if q.release != nil {
					q.release()
				}
			}()
			worker.RunSlot(ctx, q, func(ctx context.Context, slot int, j probe.Job) {
				defer func() { q.release(); q.release = nil }()
				execute(ctx, c, *helper, *core, slot, j, q.claimStarted)
			}, slot, interval, maximumPoll)
		}(slot)
	}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	status("running", "", 0)
	var ticks int
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
		case <-tick.C:
			capacity := governor.Capacity(slots, time.Now())
			status("running", fmt.Sprintf("capacity_%d", capacity), int(active.Load()))
			ticks++
			if ticks%12 == 0 {
				log.Printf("conversion_admission_metrics capacity=%d active=%d granted=%d empty=%d errors=%d memory_denied=%d capacity_denied=%d", capacity, active.Load(), metrics.granted.Swap(0), metrics.emptyClaims.Swap(0), metrics.claimErrors.Swap(0), metrics.memoryDenied.Swap(0), metrics.capacityDenied.Swap(0))
			}
		}
	}
}
func main() {
	if e := run(); e != nil {
		log.Print(e)
		os.Exit(1)
	}
}
