// Command taintguardd runs the local TaintGuard v0.1 deterministic runtime
// policy engine sidecar over HTTP.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/hamzaimran/taintguard/internal/approval"
	"github.com/hamzaimran/taintguard/internal/policy"
	"github.com/hamzaimran/taintguard/internal/receipt"
	"github.com/hamzaimran/taintguard/internal/server"
)

func main() {
	policyPath := flag.String("policy", "policy.yaml", "path to authoritative policy.yaml")
	listenAddr := flag.String("listen", "127.0.0.1:8787", "HTTP listen address")
	allowNonLoopback := flag.Bool("allow-non-loopback", false, "explicitly allow binding to non-loopback interfaces")
	receiptsPath := flag.String("receipts", "receipts.jsonl", "path to append-only AER-1 JSONL receipt log")
	keyPrivPath := flag.String("key-priv", "", "optional path to issuer Ed25519 private key (loads if exists, generates with 0600 if missing)")
	keyOut := flag.String("key-out", "", "optional path to write issuer Ed25519 public key (ed25519:<base64url>)")
	approverPubPath := flag.String("approver-pub", "", "optional path to pinned tg-approval-v1 approver public key")
	modeOverride := flag.String("mode", "", "optional policy mode override (strict or standard)")
	keyID := flag.String("key-id", "tg-sidecar-2026-01", "issuer key_id embedded in AER-1 receipts")
	flag.Parse()

	if err := server.ValidateListenAddr(*listenAddr, *allowNonLoopback); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(1)
	}

	pol, err := policy.Load(*policyPath)
	if err != nil {
		log.Fatalf("load policy: %v", err)
	}
	if *modeOverride != "" {
		pol, err = pol.WithMode(*modeOverride)
		if err != nil {
			log.Fatalf("mode override: %v", err)
		}
	}

	pub, priv, err := loadOrCreateIssuerKey(*keyPrivPath)
	if err != nil {
		log.Fatalf("issuer key: %v", err)
	}
	if *keyOut != "" {
		if err := os.MkdirAll(filepath.Dir(*keyOut), 0755); err != nil {
			log.Fatalf("mkdir key-out: %v", err)
		}
		if err := os.WriteFile(*keyOut, []byte(approval.FormatPublicKey(pub)+"\n"), 0644); err != nil {
			log.Fatalf("write key-out: %v", err)
		}
	}

	var approverPub ed25519.PublicKey
	if *approverPubPath != "" {
		approverPub, err = approval.LoadPublicKeyFile(*approverPubPath)
		if err != nil {
			log.Fatalf("load approver-pub: %v", err)
		}
	}

	store, err := receipt.OpenStore(*receiptsPath, *keyID, priv)
	if err != nil {
		log.Fatalf("open receipt store: %v", err)
	}
	defer func() {
		if cerr := store.Close(); cerr != nil {
			log.Printf("close receipt store: %v", cerr)
		}
	}()
	if rec := store.Recovered(); rec != nil {
		log.Printf("recovered durable state: receipts=%d sessions=%d burned_nonces=%d",
			rec.TotalReceipts, len(rec.Sessions), len(rec.BurnedNonces))
	}

	verifier := approval.NewVerifier(
		approverPub,
		time.Duration(pol.Approval.MaxTTLSeconds)*time.Second,
		time.Duration(pol.Approval.ClockSkewSeconds)*time.Second,
	)

	srv, err := server.New(server.Config{
		Policy:   pol,
		KeyID:    *keyID,
		Receipts: store,
		Verifier: verifier,
	})
	if err != nil {
		log.Fatalf("init server: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("taintguardd listening on %s (mode=%s, key_id=%s, approver_pinned=%t, receipts=%s)",
			*listenAddr, pol.Mode, *keyID, len(approverPub) == ed25519.PublicKeySize, *receiptsPath)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatalf("http server error: %v", err)
		}
	case <-ctx.Done():
		log.Printf("shutdown signal received; draining connections")
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutCtx); err != nil {
			log.Printf("graceful shutdown error: %v", err)
		}
	}
	fmt.Fprintln(os.Stderr, "taintguardd stopped cleanly")
}

func loadOrCreateIssuerKey(path string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if path == "" {
		return ed25519.GenerateKey(rand.Reader)
	}
	if _, err := os.Stat(path); err == nil {
		priv, err := approval.LoadPrivateKeyFile(path)
		if err != nil {
			return nil, nil, err
		}
		return priv.Public().(ed25519.PublicKey), priv, nil
	} else if !os.IsNotExist(err) {
		return nil, nil, fmt.Errorf("stat %s: %w", path, err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate Ed25519 keypair: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, nil, fmt.Errorf("mkdir %s: %w", filepath.Dir(path), err)
	}
	// Never clobber an existing file created concurrently.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, nil, fmt.Errorf("create %s: %w", path, err)
	}
	encoded := approval.FormatPrivateKey(priv) + "\n"
	if _, err := f.WriteString(encoded); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, nil, fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, nil, fmt.Errorf("sync %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return nil, nil, fmt.Errorf("close %s: %w", path, err)
	}
	return pub, priv, nil
}
