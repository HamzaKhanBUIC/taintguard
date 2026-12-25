// Command taintguard provides offline AER-1 v0.4 receipt verification and
// ephemeral Ed25519 key generation utilities.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hamzaimran/taintguard/internal/approval"
	"github.com/hamzaimran/taintguard/internal/jcs"
	"github.com/hamzaimran/taintguard/internal/receipt"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "verify":
		if err := runVerify(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			os.Exit(1)
		}
	case "keygen":
		if err := runKeygen(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			os.Exit(1)
		}
	case "approve":
		if err := runApprove(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  taintguard verify <receipts.jsonl> --pubkey <path> [--head <path>]")
	fmt.Fprintln(os.Stderr, "  taintguard keygen --priv-out <path> --pub-out <path>")
	fmt.Fprintln(os.Stderr, "  taintguard approve --priv <path> --tenant <id> --session <id> --tool <name> --tool-version <ver> --args-json <json> --approver <id> [--ttl 300]")
}

func runVerify(args []string) error {
	// Support both `verify <file> --pubkey <path> [--head <path>]` and flags before <file>.
	var positional []string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--pubkey" || a == "-pubkey" || a == "--head" || a == "-head" {
			flagArgs = append(flagArgs, a)
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		if strings.HasPrefix(a, "--pubkey=") || strings.HasPrefix(a, "-pubkey=") ||
			strings.HasPrefix(a, "--head=") || strings.HasPrefix(a, "-head=") {
			flagArgs = append(flagArgs, a)
			continue
		}
		positional = append(positional, a)
	}

	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	pubkeyPath := fs.String("pubkey", "", "path to issuer Ed25519 public key")
	headPath := fs.String("head", "", "optional path to signed checkpoint anchor (.head.json)")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(positional) != 1 || *pubkeyPath == "" {
		return fmt.Errorf("usage: taintguard verify <receipts.jsonl> --pubkey <path> [--head <path>]")
	}

	pub, err := approval.LoadPublicKeyFile(*pubkeyPath)
	if err != nil {
		return err
	}
	report, err := receipt.VerifyJSONLFileWithHead(positional[0], *headPath, pub)
	if err != nil {
		return err
	}
	fmt.Printf("PASS: %d receipts across %d session(s) verified (Ed25519 JCS signatures, metadata_hash, seq, prev_receipt_hash, workflow_merkle_root)\n",
		report.Receipts, report.Sessions)
	return nil
}

func runKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	privOut := fs.String("priv-out", "", "path to write Ed25519 private key (0600)")
	pubOut := fs.String("pub-out", "", "path to write Ed25519 public key (0644)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *privOut == "" || *pubOut == "" {
		return fmt.Errorf("usage: taintguard keygen --priv-out <path> --pub-out <path>")
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate Ed25519 keypair: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(*privOut), 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*pubOut), 0755); err != nil {
		return err
	}

	// Never print the private key to stdout/stderr.
	privEncoded := approval.FormatPrivateKey(priv) + "\n"
	if err := os.WriteFile(*privOut, []byte(privEncoded), 0600); err != nil {
		return fmt.Errorf("write private key: %w", err)
	}
	pubEncoded := approval.FormatPublicKey(pub) + "\n"
	if err := os.WriteFile(*pubOut, []byte(pubEncoded), 0644); err != nil {
		return fmt.Errorf("write public key: %w", err)
	}
	fmt.Printf("Generated TEST_ONLY/ephemeral Ed25519 keypair: pub=%s priv=%s\n", *pubOut, *privOut)
	return nil
}

func runApprove(args []string) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	privPath := fs.String("priv", "", "path to approver Ed25519 private key")
	tenantID := fs.String("tenant", "", "tenant_id")
	sessionID := fs.String("session", "", "session_id")
	toolName := fs.String("tool", "", "tool_name")
	toolVer := fs.String("tool-version", "", "tool_version")
	argsJSON := fs.String("args-json", "", "JSON object of exact tool arguments")
	approverID := fs.String("approver", "", "approver_id")
	ttlSec := fs.Int("ttl", int(approval.DefaultMaxTTL.Seconds()), "approval TTL in seconds (1..300)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *privPath == "" || *tenantID == "" || *sessionID == "" || *toolName == "" ||
		*toolVer == "" || *argsJSON == "" || *approverID == "" {
		return fmt.Errorf("usage: taintguard approve --priv <path> --tenant <id> --session <id> --tool <name> --tool-version <ver> --args-json <json> --approver <id> [--ttl 300]")
	}
	if *ttlSec < 1 || *ttlSec > int(approval.DefaultMaxTTL.Seconds()) {
		return fmt.Errorf("ttl must be between 1 and %d seconds", int(approval.DefaultMaxTTL.Seconds()))
	}

	priv, err := approval.LoadPrivateKeyFile(*privPath)
	if err != nil {
		return err
	}
	rawArgs := []byte(*argsJSON)
	if err := jcs.RejectDuplicateKeys(rawArgs); err != nil {
		return fmt.Errorf("invalid args-json: %w", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(rawArgs, &obj); err != nil || obj == nil {
		return fmt.Errorf("args-json must be a valid JSON object")
	}
	canonArgs, err := jcs.Canonicalize(rawArgs)
	if err != nil {
		return fmt.Errorf("canonicalize args-json: %w", err)
	}
	argsHash := jcs.SHA256Prefixed(canonArgs)

	var nonceBytes [12]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return fmt.Errorf("generate approval nonce: %w", err)
	}
	nonce := "apv_" + hex.EncodeToString(nonceBytes[:])
	now := time.Now().UTC()

	tok, err := approval.Sign(priv, approval.Payload{
		DomainSep:     approval.DomainSep,
		ApprovalNonce: nonce,
		TenantID:      *tenantID,
		SessionID:     *sessionID,
		ToolName:      *toolName,
		ToolVersion:   *toolVer,
		ArgsJCSSHA256: argsHash,
		IssuedAt:      now.Format(time.RFC3339),
		ExpiresAt:     now.Add(time.Duration(*ttlSec) * time.Second).Format(time.RFC3339),
		ApproverID:    *approverID,
	})
	if err != nil {
		return fmt.Errorf("sign approval token: %w", err)
	}
	return json.NewEncoder(os.Stdout).Encode(tok)
}
