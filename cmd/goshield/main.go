package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sonalibiswas242/goshield/internal/config"
	"github.com/sonalibiswas242/goshield/internal/proxy"
	"github.com/sonalibiswas242/goshield/internal/telemetry"
	"go.uber.org/zap"
)

func main() {
	cfgPath := flag.String("config", "configs/goshield.yaml", "path to config file")
	flag.Parse()

	// ── Config ──────────────────────────────────────────────────────────────
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "goshield: config error: %v\n", err)
		os.Exit(1)
	}

	// ── Logger ───────────────────────────────────────────────────────────────
	level := cfg.Telemetry.LogLevel
	if level == "" {
		level = "info"
	}
	log, err := telemetry.NewLogger(level)
	if err != nil {
		fmt.Fprintf(os.Stderr, "goshield: logger error: %v\n", err)
		os.Exit(1)
	}
	defer log.Sync() //nolint:errcheck

	// ── Metrics ──────────────────────────────────────────────────────────────
	metrics := telemetry.NewMetrics()

	// ── Router ───────────────────────────────────────────────────────────────
	router, err := proxy.New(cfg, log, metrics)
	if err != nil {
		log.Fatal("building router", zap.Error(err))
	}

	// Register health + metrics on the main mux
	mux := http.NewServeMux()
	mux.Handle("/healthz", proxy.HealthHandler())
	mux.Handle("/metrics", telemetry.MetricsHandler())
	// RequestID wraps everything — every request gets a traceable ID.
	mux.Handle("/", middleware.RequestID(router))

	var servers []*http.Server

	// ── HTTP listener ────────────────────────────────────────────────────────
	if cfg.Server.HTTPAddr != "" {
		srv := &http.Server{
			Addr:         cfg.Server.HTTPAddr,
			Handler:      mux,
			ReadTimeout:  cfg.Server.Timeout,
			WriteTimeout: cfg.Server.Timeout,
			IdleTimeout:  2 * cfg.Server.Timeout,
		}
		servers = append(servers, srv)
		go func() {
			log.Info("HTTP listener starting", zap.String("addr", cfg.Server.HTTPAddr))
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatal("HTTP listener failed", zap.Error(err))
			}
		}()
	}

	// ── HTTPS listener (TLS termination) ─────────────────────────────────────
	if cfg.Server.HTTPSAddr != "" {
		tlsCert, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		if err != nil {
			log.Fatal("loading TLS certificate", zap.Error(err))
		}

		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			// Enforce TLS 1.2+ — TLS 1.0/1.1 are deprecated.
			MinVersion: tls.VersionTLS12,
			// Prefer server cipher order for forward secrecy.
			PreferServerCipherSuites: true,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			},
		}

		srv := &http.Server{
			Addr:         cfg.Server.HTTPSAddr,
			Handler:      mux,
			TLSConfig:    tlsCfg,
			ReadTimeout:  cfg.Server.Timeout,
			WriteTimeout: cfg.Server.Timeout,
			IdleTimeout:  2 * cfg.Server.Timeout,
		}
		servers = append(servers, srv)
		go func() {
			log.Info("HTTPS listener starting", zap.String("addr", cfg.Server.HTTPSAddr))
			if err := srv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				log.Fatal("HTTPS listener failed", zap.Error(err))
			}
		}()
	}

	// ── Metrics server ───────────────────────────────────────────────────────
	if cfg.Telemetry.MetricsAddr != "" {
		metricsMux := http.NewServeMux()
		metricsMux.Handle("/metrics", telemetry.MetricsHandler())
		metricsSrv := &http.Server{
			Addr:    cfg.Telemetry.MetricsAddr,
			Handler: metricsMux,
		}
		servers = append(servers, metricsSrv)
		go func() {
			log.Info("metrics server starting", zap.String("addr", cfg.Telemetry.MetricsAddr))
			if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Error("metrics server failed", zap.Error(err))
			}
		}()
	}

	// ── Graceful shutdown ────────────────────────────────────────────────────
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	sig := <-quit
	log.Info("shutdown signal received", zap.String("signal", sig.String()))

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	for _, srv := range servers {
		if err := srv.Shutdown(ctx); err != nil {
			log.Error("server shutdown error", zap.Error(err))
		}
	}
	log.Info("goshield stopped cleanly")
}
