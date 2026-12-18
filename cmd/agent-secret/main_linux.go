package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"github.com/kovyrin/agent-secret/internal/cli"
	"github.com/kovyrin/agent-secret/internal/processhardening"
)

func main() {
	if err := useDesktopHome(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "agent-secret: cannot resolve desktop home:", err)
		os.Exit(1)
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// Keep the audit log, desktop SDK and Qt theme on the same account even
// when an agent supplies a private HOME.
func useDesktopHome() error {
	u, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		return err
	}
	if !filepath.IsAbs(u.HomeDir) {
		return errors.New("account has no absolute home directory")
	}
	return os.Setenv("HOME", u.HomeDir)
}

func run(args []string, stdout io.Writer, stderr io.Writer) int {
	if err := processhardening.DisableCoreDumps(); err != nil {
		_, _ = fmt.Fprintf(stderr, "agent-secret: disable core dumps: %v\n", err)
		return 1
	}
	return cli.NewApp(nil, stdout, stderr).RunOmarchy(context.Background(), args)
}
