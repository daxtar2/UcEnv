package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"time"

	"github.com/spf13/cobra"

	"github.com/pentest-control-env/pce/internal/adapter/mcp"
	"github.com/pentest-control-env/pce/internal/config"
)

func newServeCmd() *cobra.Command {
	var file, httpAddr string
	var stdio bool
	cmd := &cobra.Command{
		Use:     "serve",
		Short:   "Serve the MCP tool plane (mode A)",
		Example: "  pce serve -f engagement.yaml --http 0.0.0.0:9000",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !stdio && httpAddr == "" {
				return errors.New("serve requires --http or --stdio")
			}
			eng, err := config.Load(file)
			if err != nil {
				return err
			}
			rt, err := openRuntime(eng)
			if err != nil {
				return err
			}
			host, err := mcp.Assemble(eng, rt)
			if err != nil {
				return err
			}
			defer host.Close()
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			errCh := make(chan error, 4)
			if eng.Spec.Network.ProxyListen != "" && host.Proxy != nil {
				srv := &http.Server{Addr: eng.Spec.Network.ProxyListen, Handler: host.Proxy, ReadHeaderTimeout: 10 * time.Second}
				go func() {
					if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
						errCh <- err
					}
				}()
				go func() {
					<-ctx.Done()
					_ = srv.Shutdown(context.Background())
				}()
				fmt.Fprintf(cmd.OutOrStdout(), "proxy listening on %s\n", eng.Spec.Network.ProxyListen)
			}
			if eng.Spec.HITL.APIListen != "" && host.HITL != nil {
				srv := &http.Server{Addr: eng.Spec.HITL.APIListen, Handler: host.HITL.Handler(), ReadHeaderTimeout: 10 * time.Second}
				go func() {
					if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
						errCh <- err
					}
				}()
				go func() {
					<-ctx.Done()
					_ = srv.Shutdown(context.Background())
				}()
				fmt.Fprintf(cmd.OutOrStdout(), "hitl listening on %s\n", eng.Spec.HITL.APIListen)
			}
			if httpAddr != "" {
				mcpSrv := &http.Server{Addr: httpAddr, Handler: host.Handler(), ReadHeaderTimeout: 10 * time.Second}
				go func() {
					if err := mcpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
						errCh <- err
					}
				}()
				go func() {
					<-ctx.Done()
					_ = mcpSrv.Shutdown(context.Background())
				}()
				fmt.Fprintf(cmd.OutOrStdout(), "mcp http listening on %s\n", httpAddr)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "recorder %s\n", host.LogPath)
			if stdio {
				go func() {
					err := (&mcp.Server{Host: host}).ServeStdio(ctx, cmd.InOrStdin(), cmd.OutOrStdout())
					if err != nil && !errors.Is(err, context.Canceled) {
						errCh <- err
						return
					}
					errCh <- errServeDone
				}()
			}
			select {
			case <-ctx.Done():
				return nil
			case err := <-errCh:
				if errors.Is(err, errServeDone) {
					return nil
				}
				return err
			}
		},
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "path to engagement.yaml")
	cmd.Flags().StringVar(&httpAddr, "http", "", "streamable HTTP listen address, for example 0.0.0.0:9000")
	cmd.Flags().BoolVar(&stdio, "stdio", false, "serve JSON-RPC on stdin and stdout")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

var errServeDone = errors.New("stdio closed")
