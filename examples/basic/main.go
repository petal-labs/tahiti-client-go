// Command basic demonstrates an end-to-end workflow against a Tahiti service
// using github.com/petal-labs/tahiti-client-go/client.
//
// Required environment variables:
//   - TAHITI_URL: HTTPS origin of the Tahiti service (e.g. https://localhost:8443)
//   - TAHITI_CA_CERT: path to the PEM CA bundle that issued the server certificate
//   - TAHITI_CLIENT_CERT: path to the client mTLS certificate chain (PEM)
//   - TAHITI_CLIENT_KEY: path to the client mTLS private key (PEM)
//   - TAHITI_IMAGE: digest-pinned sandbox image (registry/repo@sha256:...)
//
// Optional environment variables:
//   - TAHITI_SANDBOX_ID: sandbox identifier (defaults to "example-sandbox")
//   - TAHITI_KEY_EXCHANGE: set to "classical" behind legacy middleboxes that drop
//     hybrid X25519MLKEM768 ClientHello records (defaults to "hybrid")
//
// Run with:
//
//	go run ./examples/basic
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/petal-labs/tahiti-client-go/client"
)

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) (retErr error) {
	baseURL, err := requiredEnv("TAHITI_URL")
	if err != nil {
		return err
	}
	caPath, err := requiredEnv("TAHITI_CA_CERT")
	if err != nil {
		return err
	}
	certPath, err := requiredEnv("TAHITI_CLIENT_CERT")
	if err != nil {
		return err
	}
	keyPath, err := requiredEnv("TAHITI_CLIENT_KEY")
	if err != nil {
		return err
	}
	image, err := requiredEnv("TAHITI_IMAGE")
	if err != nil {
		return err
	}
	sandboxID := os.Getenv("TAHITI_SANDBOX_ID")
	if sandboxID == "" {
		sandboxID = "example-sandbox"
	}

	rootPEM, err := os.ReadFile(caPath)
	if err != nil {
		return fmt.Errorf("read CA certificate: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return errors.New("TAHITI_CA_CERT contains no valid PEM certificates")
	}
	identity, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("load client mTLS keypair: %w", err)
	}

	kxPolicy := client.KeyExchangeHybrid
	if os.Getenv("TAHITI_KEY_EXCHANGE") == "classical" {
		kxPolicy = client.KeyExchangeClassical
	}

	// Build an mTLS TLS 1.3 client (hybrid X25519MLKEM768 by default).
	c, err := client.New(client.Config{
		BaseURL: baseURL,
		TLS: &tls.Config{
			RootCAs:      roots,
			Certificates: []tls.Certificate{identity},
		},
		KeyExchange: kxPolicy,
		Timeout:     time.Minute,
	})
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}

	version := client.ProtocolVersion{Major: client.ProtocolMajor, Minor: client.ProtocolMinor}
	idempotencyKey := "claim-" + sandboxID
	spec := client.SandboxSpec{
		Version:   version,
		SandboxId: sandboxID,
		Image:     image,
		Scopes:    []string{"process.exec", "fs.read", "fs.write"},
	}

	// 1. Acquire a sandbox and replay with the same idempotency key until Ready.
	claim, err := c.CreateSandbox(ctx, idempotencyKey, spec)
	if err != nil {
		return fmt.Errorf("create sandbox: %w", err)
	}
	for claim.State == client.SandboxPending {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
		claim, err = c.CreateSandbox(ctx, idempotencyKey, spec)
		if err != nil {
			return fmt.Errorf("replay create sandbox: %w", err)
		}
	}

	// Always release the sandbox on exit using the same idempotency key.
	defer func() {
		releaseCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		status, err := c.ReleaseSandbox(releaseCtx, idempotencyKey, sandboxID)
		if err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("release sandbox: %w", err))
			return
		}
		fmt.Printf("sandbox %s released (%s)\n", status.SandboxId, status.State)
	}()

	if claim.State != client.SandboxReady {
		return fmt.Errorf("sandbox entered unexpected state %s", claim.State)
	}
	fmt.Printf("sandbox %s ready under lease %s\n", claim.SandboxId, claim.LeaseId)

	return runInSandbox(ctx, c, version, sandboxID, claim.LeaseId)
}

func runInSandbox(ctx context.Context, c *client.Client, version client.ProtocolVersion, sandboxID, leaseID string) error {
	// 2. Create a directory and atomically write a file into /workspace.
	dir := "demo"
	parents := true
	if _, err := c.CreateDirectory(ctx, leaseID, client.DirectoryCreateRequest{
		Version:   version,
		SandboxId: sandboxID,
		Path:      dir,
		Parents:   &parents,
		Scopes:    []string{"fs.write"},
	}); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}

	payload := []byte("hello from tahiti-client-go\n")
	sum := sha256.Sum256(payload)
	overwrite := true
	written, err := c.WriteFile(ctx, leaseID, client.FileWriteRequest{
		Version:   version,
		SandboxId: sandboxID,
		Path:      dir + "/greeting.txt",
		Size:      uint64(len(payload)),
		Sha256:    hex.EncodeToString(sum[:]),
		Overwrite: &overwrite,
		Scopes:    []string{"fs.write"},
	}, payload)
	if err != nil {
		return fmt.Errorf("write file: %w", err)
	}
	fmt.Printf("wrote %d bytes (sha256=%s)\n", written.Size, written.Sha256)

	// 3. Read the file back and list the directory.
	readResult, err := c.ReadFile(ctx, leaseID, client.FileReadRequest{
		Version:   version,
		SandboxId: sandboxID,
		Path:      dir + "/greeting.txt",
		MaxBytes:  32768,
		Scopes:    []string{"fs.read"},
	})
	if err != nil {
		return fmt.Errorf("read file: %w", err)
	}
	fmt.Printf("read back: %s\n", strings.TrimRight(string(readResult.Data), "\r\n"))

	listing, err := c.ListFiles(ctx, leaseID, client.FileListRequest{
		Version:   version,
		SandboxId: sandboxID,
		Path:      &dir,
		Scopes:    []string{"fs.read"},
	})
	if err != nil {
		return fmt.Errorf("list files: %w", err)
	}
	fmt.Printf("entries in %s/: %d\n", dir, len(listing.Entries))

	// 4. Execute a command directly (no shell) and inspect bounded v1.9 output.
	execResult, err := c.Exec(ctx, leaseID, client.ExecRequest{
		Version:   version,
		SandboxId: sandboxID,
		Argv:      []string{"/bin/cat", "greeting.txt"},
		Cwd:       &dir,
		TimeoutMs: 10000,
		Scopes:    []string{"process.exec"},
	})
	if err != nil {
		return fmt.Errorf("exec: %w", err)
	}
	if execResult != nil {
		var exitCode int32
		if execResult.ExitCode != nil {
			exitCode = *execResult.ExitCode
		}
		fmt.Printf(
			"exec %s (exit=%d, duration=%dms)\nstdout: %s\nstderr: %s\n",
			execResult.Termination,
			exitCode,
			execResult.DurationMs,
			strings.TrimRight(string(execResult.Stdout), "\r\n"),
			strings.TrimRight(string(execResult.Stderr), "\r\n"),
		)
	} else {
		fmt.Println("exec accepted (server negotiated protocol 1.6-1.8)")
	}

	// 5. Renew the active lease when running longer workloads.
	renewed, err := c.RenewLease(ctx, leaseID, client.LeaseRenewRequest{
		Version:   version,
		SandboxId: sandboxID,
	})
	if err != nil {
		return fmt.Errorf("renew lease: %w", err)
	}
	fmt.Printf("lease renewed until %d\n", renewed.ExpiresAtUnixMs)

	return nil
}

func requiredEnv(name string) (string, error) {
	value := os.Getenv(name)
	if value == "" {
		return "", fmt.Errorf("missing required environment variable %s", name)
	}
	return value, nil
}
