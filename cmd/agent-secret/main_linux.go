package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/kovyrin/agent-secret/internal/cli"
	"github.com/kovyrin/agent-secret/internal/processhardening"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout io.Writer, stderr io.Writer) int {
	if err := processhardening.DisableCoreDumps(); err != nil {
		_, _ = fmt.Fprintf(stderr, "agent-secret: disable core dumps: %v\n", err)
		return 1
	}
	return cli.NewApp(nil, stdout, stderr).RunOmarchy(context.Background(), args)
}
