package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/pentest-control-env/pce/internal/policy"
)

func newApproveCmd() *cobra.Command {
	var api, listen, id, decision, operator, feedback string
	cmd := &cobra.Command{
		Use:     "approve",
		Short:   "Serve or decide pending HITL approvals",
		Example: "  pce approve --api http://127.0.0.1:18790\n  pce approve --listen 127.0.0.1:18790",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if listen != "" {
				return serveApprove(cmd, listen)
			}
			if api == "" {
				return fmt.Errorf("approve: set --api or --listen")
			}
			return clientApprove(cmd, api, id, decision, operator, feedback)
		},
	}
	cmd.Flags().StringVar(&api, "api", "", "HITL API base URL")
	cmd.Flags().StringVar(&listen, "listen", "", "serve the HITL API on this address")
	cmd.Flags().StringVar(&id, "id", "", "pending request id")
	cmd.Flags().StringVar(&decision, "decision", "", "approve, reject, reject_rollback, or abort")
	cmd.Flags().StringVar(&operator, "operator", "", "operator name")
	cmd.Flags().StringVar(&feedback, "feedback", "", "operator feedback")
	return cmd
}

func serveApprove(cmd *cobra.Command, addr string) error {
	svc, err := policy.NewService(nil, "reject", 300*time.Second)
	if err != nil {
		return err
	}
	server := &http.Server{Addr: addr, Handler: svc.Handler(), ReadHeaderTimeout: 5 * time.Second}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "hitl api listening on %s\n", addr)
	return server.ListenAndServe()
}

func clientApprove(cmd *cobra.Command, api, id, decision, operator, feedback string) error {
	base := strings.TrimRight(api, "/")
	client := &http.Client{Timeout: 10 * time.Second}
	if id == "" {
		resp, err := client.Get(base + "/api/v1/hitl/pending")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("approve: pending: %s", bytes.TrimSpace(body))
		}
		_, err = cmd.OutOrStdout().Write(body)
		return err
	}
	if decision == "" {
		return fmt.Errorf("approve: --decision is required with --id")
	}
	switch decision {
	case "approve", "reject", "reject_rollback", "abort":
	default:
		return fmt.Errorf("approve: decision %q is not permitted", decision)
	}
	payload, err := json.Marshal(map[string]string{
		"decision": decision,
		"operator": operator,
		"feedback": feedback,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, base+"/api/v1/hitl/"+id+"/decide", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("approve: decide: %s", bytes.TrimSpace(body))
	}
	_, err = cmd.OutOrStdout().Write(body)
	return err
}
