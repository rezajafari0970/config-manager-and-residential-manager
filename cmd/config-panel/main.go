package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/panel"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/resources"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

type config struct {
	Listen       string `json:"listen"`
	PublicOrigin string `json:"public_origin"`
	Database     string `json:"database"`
	MasterKey    string `json:"master_key"`
}

func run() error {
	file := flag.String("config", "/etc/config-repair/panel.json", "protected runtime configuration")
	initialize := flag.Bool("initialize", false, "initialize a new unused database and exit")
	bind := flag.Bool("bind-database", false, "verify and bind the existing database to its protected configuration, then exit")
	flag.Parse()
	if *initialize && *bind {
		return errors.New("select only one provisioning operation")
	}
	f, e := os.Open(*file)
	if e != nil {
		return e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return e
	}
	if info.Mode().Perm()&0007 != 0 {
		return errors.New("runtime config must be private")
	}
	var c config
	d := json.NewDecoder(io.LimitReader(f, 16384))
	d.DisallowUnknownFields()
	if e = d.Decode(&c); e != nil {
		return errors.New("invalid runtime configuration")
	}
	if e = d.Decode(new(any)); e != io.EOF {
		return errors.New("extra runtime configuration data")
	}
	host, _, e := net.SplitHostPort(c.Listen)
	if e != nil {
		return errors.New("loopback listener required")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("loopback listener required")
	}
	key, e := base64.StdEncoding.DecodeString(c.MasterKey)
	if e != nil || len(key) != 32 {
		return errors.New("invalid master key")
	}
	if !filepath.IsAbs(c.Database) {
		return errors.New("absolute database path required")
	}
	bindingPath := *file + ".database-id"
	if *bind {
		return bindDatabase(bindingPath, c.Database, key)
	}
	if *initialize {
		if e = os.MkdirAll(filepath.Dir(c.Database), 0700); e != nil {
			return e
		}
	}
	var binding string
	if !*initialize {
		binding, e = readBinding(bindingPath)
		if e != nil {
			return e
		}
		if binding == "" {
			return errors.New("database identity binding missing; verify existing data with -bind-database")
		}
	}
	lock, e := os.OpenFile(filepath.Join(filepath.Dir(c.Database), "worker.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return errors.New("another collector owns this database")
	}
	if *initialize {
		return initializeDatabase(c.Database, bindingPath, key)
	}
	store, e := panel.OpenExisting(c.Database, key, binding)
	if e != nil {
		return e
	}
	defer store.Close()
	app, e := panel.NewServer(store, c.PublicOrigin)
	if e != nil {
		return e
	}
	socketPath := filepath.Join(filepath.Dir(c.Database), "probe.sock")
	if e = os.Remove(socketPath); e != nil && !os.IsNotExist(e) {
		return e
	}
	listener, e := net.Listen("unix", socketPath)
	if e != nil {
		return e
	}
	defer listener.Close()
	defer os.Remove(socketPath)
	if e = os.Chmod(socketPath, 0600); e != nil {
		return e
	}
	privateServer := &http.Server{Handler: store.PrivateProbeHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	privateResult := make(chan error, 1)
	go func() { privateResult <- privateServer.Serve(listener) }()
	defer privateServer.Close()
	engine := store.NewEngine()
	engine.SetResourceController(&resources.Controller{})
	engine.SetResourceBudget(resources.Budget{Directory: os.Getenv("CONFIG_REPAIR_RESOURCE_DIR")})
	app.SetEngine(engine)
	server := &http.Server{Addr: c.Listen, Handler: app.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 2 * time.Minute, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 * 1024}
	// Bind the public and private listeners before reporting service readiness.
	publicListener, e := net.Listen("tcp", server.Addr)
	if e != nil {
		return e
	}
	defer publicListener.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	engineResult := make(chan error, 1)
	go func() { engineResult <- engine.Run(ctx) }()
	preparationDone := make(chan struct{})
	go func() { defer close(preparationDone); store.RunPreparer(ctx) }()
	defer func() { stop(); <-preparationDone }()
	networkDone := make(chan struct{})
	go func() { defer close(networkDone); store.RunNetworkClassifier(ctx) }()
	defer func() { stop(); <-networkDone }()
	// Reconcile dynamic retained/egress inputs not covered by an ordinary source
	// ingestion transaction. Never bypass live eligibility or publish evidence.
	queueRepairDone := make(chan struct{})
	go func() { defer close(queueRepairDone); store.RunConversionQueueReconciler(ctx) }()
	defer func() { stop(); <-queueRepairDone }()
	httpResult := make(chan error, 1)
	go func() { httpResult <- server.Serve(publicListener) }()
	go watchdog(ctx, engine, store)
	log.Print("config manager running; passwordless management and raw collector enabled")
	select {
	case <-ctx.Done():
	case e = <-privateResult:
		stop()
	case e = <-engineResult:
		if e == nil {
			e = errors.New("collector stopped unexpectedly")
		}
		stop()
		engineResult = nil
	case e = <-httpResult:
		if errors.Is(e, http.ErrServerClosed) {
			e = nil
		}
		stop()
		httpResult = nil
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdown)
	if engineResult != nil {
		if workerErr := <-engineResult; e == nil {
			e = workerErr
		}
	}
	return e
}
func main() {
	if e := run(); e != nil {
		log.Print(e)
		os.Exit(1)
	}
}
