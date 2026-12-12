package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "pce-agentd:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("pce-agentd", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	listen := fs.String("listen", "unix:///tmp/pce-agentd.sock", "listen address: vsock://:5000 or unix:///path")
	cmdLine := fs.String("cmd", "", "mode B entry command supervised by this agent")
	if err := fs.Parse(args); err != nil {
		return err
	}
	argv, err := wrappedArgv(*cmdLine)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var stopChild func()
	if len(argv) > 0 {
		stopChild, err = supervise(ctx, argv)
		if err != nil {
			return err
		}
		defer stopChild()
	}
	ln, err := listenSpec(*listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	agent := newAgent()
	return serve(ctx, ln, agent)
}

func wrappedArgv(flagCmd string) ([]string, error) {
	if strings.TrimSpace(flagCmd) != "" {
		return splitCommand(flagCmd)
	}
	raw, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return nil, nil
	}
	return parseWrappedCmdline(string(raw))
}

func splitCommand(line string) ([]string, error) {
	fields, err := splitArgs(line)
	if err != nil {
		return nil, err
	}
	if len(fields) == 0 {
		return nil, errors.New("empty --cmd")
	}
	return fields, nil
}
