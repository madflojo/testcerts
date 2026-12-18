//go:build darwin || linux

package testcerts

import (
	"context"
	"errors"
	"flag"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestGenerateCertsToTempFilePartialFailure(t *testing.T) {
	const childDirectory = "TESTCERTS_PARTIAL_FAILURE_DIRECTORY"
	if dir := os.Getenv(childDirectory); dir != "" {
		checkPartialTempFileFailure(t, dir)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	args := []string{"-test.run=^TestGenerateCertsToTempFilePartialFailure$"}
	// Include the child process's execution in the parent test's coverage report.
	if coverDir := flag.Lookup("test.gocoverdir"); coverDir != nil && coverDir.Value.String() != "" {
		args = append(args, "-test.gocoverdir="+coverDir.Value.String())
	}
	cmd := exec.CommandContext(ctx, os.Args[0], args...)
	cmd.WaitDelay = time.Second
	cmd.Env = append(os.Environ(), childDirectory+"="+t.TempDir())
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("temporary-file failure subprocess: %v\n%s", err, output)
	}
}

func checkPartialTempFileFailure(t *testing.T, dir string) {
	t.Helper()
	// Initialize cryptographic and runtime resources before exhausting descriptors.
	NewCA()
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	if err := null.Close(); err != nil {
		t.Fatal(err)
	}
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	if limit.Cur > 64 {
		limit.Cur = 64
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}

	var reserved []int
	for {
		fd, err := syscall.Open("/dev/null", syscall.O_RDONLY, 0)
		if errors.Is(err, syscall.EMFILE) {
			break
		}
		if err != nil {
			for _, fd := range reserved {
				_ = syscall.Close(fd)
			}
			t.Fatal(err)
		}
		reserved = append(reserved, fd)
	}
	if len(reserved) == 0 {
		t.Fatal("no descriptor available to reserve for the certificate file")
	}
	if err := syscall.Close(reserved[len(reserved)-1]); err != nil {
		t.Fatal(err)
	}
	reserved = reserved[:len(reserved)-1]

	cert, key, err := GenerateCertsToTempFile(dir)
	for _, fd := range reserved {
		_ = syscall.Close(fd)
	}
	if !errors.Is(err, syscall.EMFILE) {
		t.Fatalf("error = %v, want descriptor exhaustion", err)
	}
	var pathError *os.PathError
	if !errors.As(err, &pathError) || !strings.HasSuffix(pathError.Path, ".key") {
		t.Fatalf("error = %v, want failure creating the key after the certificate", err)
	}
	if cert != "" || key != "" {
		t.Fatalf("error returned file names %q, %q", cert, key)
	}
	assertDirectoryEmpty(t, dir)
}
