package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/pentest-control-env/pce/internal/adapter/mcp"
	"github.com/pentest-control-env/pce/internal/config"
	"github.com/pentest-control-env/pce/internal/recorder"
	"github.com/pentest-control-env/pce/internal/runtime"
)

func newVerifyLogCmd() *cobra.Command {
	var runDir string
	cmd := &cobra.Command{
		Use:   "verify-log",
		Short: "Verify an append-only recorder hash chain",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			path := runDir + "/events.jsonl"
			if err := recorder.VerifyLog(path); err != nil {
				return err
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "ok %s\n", path)
			return err
		},
	}
	cmd.Flags().StringVar(&runDir, "run-dir", "", "directory containing events.jsonl")
	_ = cmd.MarkFlagRequired("run-dir")
	return cmd
}

func newExportCmd() *cobra.Command {
	var runDir, format string
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export ATIF, OpenTelemetry spans, and metrics.json",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			log, err := recorder.Open(runDir+"/events.jsonl", nil)
			if err != nil {
				return err
			}
			events, err := log.Events()
			if err != nil {
				return err
			}
			formats := splitFormat(format)
			if err := recorder.Export(runDir, events, nil, formats); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "exported %s\n", strings.Join(formats, ","))
			return err
		},
	}
	cmd.Flags().StringVar(&runDir, "run-dir", "", "directory containing events.jsonl")
	cmd.Flags().StringVar(&format, "format", "atif,otel", "atif and/or otel")
	_ = cmd.MarkFlagRequired("run-dir")
	return cmd
}

func newReplayCmd() *cobra.Command {
	var file, poc, out string
	cmd := &cobra.Command{
		Use:     "replay",
		Short:   "Clean-replay a PoC from a fresh snapshot",
		Example: "  pce replay -f engagement.yaml --poc poc.json --out replay_result.json",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			eng, err := config.Load(file)
			if err != nil {
				return err
			}
			raw, err := os.ReadFile(poc)
			if err != nil {
				return err
			}
			var spec recorder.ReplaySpec
			if err := json.Unmarshal(raw, &spec); err != nil {
				return err
			}
			if spec.EngagementID == "" {
				spec.EngagementID = eng.Metadata.Name
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			rt, err := openRuntime(eng)
			if err != nil {
				return err
			}
			host, err := mcp.Assemble(eng, rt)
			if err != nil {
				return err
			}
			defer host.Close()
			createSpec := runtime.SandboxSpec{EngagementID: spec.EngagementID, SessionID: "replay-base"}
			teardown, err := attachNetDevice(ctx, host, createSpec.SessionID, &createSpec)
			if err != nil {
				return err
			}
			defer teardown()
			id, err := rt.Create(ctx, createSpec)
			if err != nil {
				return err
			}
			defer rt.Destroy(context.Background(), id)
			snap, err := rt.Checkpoint(ctx, id, "snap_init")
			if err != nil {
				return err
			}
			if spec.SnapshotID == "" || spec.SnapshotID == "snap_init" {
				spec.SnapshotID = string(snap)
			}
			result, err := recorder.RunReplay(ctx, rt, spec, hostScrub{host}, &recorder.ReplayVia{
				Proxy: host.Proxy,
				Log:   host.Log,
				CAPEM: host.Spec.CACertPEM,
			})
			if err != nil {
				return err
			}
			encoded, err := json.MarshalIndent(result, "", "  ")
			if err != nil {
				return err
			}
			encoded = append(encoded, '\n')
			if out == "" {
				_, err = cmd.OutOrStdout().Write(encoded)
				return err
			}
			if err := os.WriteFile(out, encoded, 0o644); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "verified=%t replay=%s\n", result.Verified, result.ReplayID)
			return err
		},
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "engagement.yaml")
	cmd.Flags().StringVar(&poc, "poc", "", "PoC JSON file")
	cmd.Flags().StringVar(&out, "out", "", "write ReplayResult JSON here")
	_ = cmd.MarkFlagRequired("file")
	_ = cmd.MarkFlagRequired("poc")
	return cmd
}

type hostScrub struct {
	host *mcp.Host
}

func (h hostScrub) Scrub(s string) string {
	if h.host != nil && h.host.Scrub != nil {
		return h.host.Scrub(s)
	}
	return s
}

func splitFormat(format string) []string {
	if strings.TrimSpace(format) == "" {
		return []string{"atif", "otel"}
	}
	parts := strings.Split(format, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
