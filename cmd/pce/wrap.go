package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/pentest-control-env/pce/internal/adapter/mcp"
	"github.com/pentest-control-env/pce/internal/adapter/wrapper"
	"github.com/pentest-control-env/pce/internal/config"
)

func newWrapCmd() *cobra.Command {
	var file, rootfs, command string
	var expose []int
	var env []string
	cmd := &cobra.Command{
		Use:   "wrap",
		Short: "Host a single agent image behind the split-egress proxy (mode B)",
		Example: "  pce wrap -f engagement.yaml --rootfs /var/lib/pce/artex.ext4 " +
			"--cmd \"/app/start.sh -addr :8787\" --expose 8787 " +
			"--env ANTHROPIC_API_KEY='{{CRED_LLM_ANTHROPIC}}'",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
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
			envMap, err := parseEnv(env)
			if err != nil {
				return err
			}
			if rootfs == "" {
				rootfs = eng.Spec.Runtime.RootFSPath
			}
			spec := host.Spec
			spec.SessionID = "wrap"
			spec.RootFSPath = rootfs
			spec.WrappedCmd = strings.Fields(command)
			spec.Env = envMap
			spec.ExposePorts = append([]int(nil), expose...)
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			teardown, err := attachNetDevice(ctx, host, spec.SessionID, &spec)
			if err != nil {
				return err
			}
			defer teardown()
			var fwd wrapper.Forwarder
			if tr := controlTransport(rt); tr != nil {
				fwd = &wrapper.ProtocolForwarder{Transport: tr}
			}
			sess, err := wrapper.Start(ctx, wrapper.Options{
				Runtime:      rt,
				Spec:         spec,
				Proxy:        host.Proxy,
				ProxyListen:  eng.Spec.Network.ProxyListen,
				Forward:      fwd,
				Log:          host.Log,
				EngagementID: eng.Metadata.Name,
				Scrub:        host.Scrub,
			})
			if err != nil {
				return err
			}
			defer sess.Close()
			host.BindDefaultSandbox(sess.Sandbox)
			for _, port := range expose {
				fmt.Fprintf(cmd.OutOrStdout(), "expose guest %d on http://%s\n", port, sess.Expose[port])
			}
			if eng.Spec.Network.ProxyListen != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "proxy listening on %s\n", eng.Spec.Network.ProxyListen)
			}
			if eng.Spec.HITL.APIListen != "" && host.HITL != nil {
				go func() {
					_ = httpServeHITL(ctx, eng.Spec.HITL.APIListen, host)
				}()
				fmt.Fprintf(cmd.OutOrStdout(), "hitl listening on %s\n", eng.Spec.HITL.APIListen)
			}
			<-ctx.Done()
			return nil
		},
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "path to engagement.yaml")
	cmd.Flags().StringVar(&rootfs, "rootfs", "", "guest ext4 rootfs")
	cmd.Flags().StringVar(&command, "cmd", "", "command pce-agentd starts inside the guest")
	cmd.Flags().IntSliceVar(&expose, "expose", nil, "guest port to reverse-proxy on 127.0.0.1")
	cmd.Flags().StringArrayVar(&env, "env", nil, "guest environment entry KEY=VALUE (placeholders only)")
	_ = cmd.MarkFlagRequired("file")
	_ = cmd.MarkFlagRequired("cmd")
	_ = cmd.MarkFlagRequired("expose")
	return cmd
}

func parseEnv(pairs []string) (map[string]string, error) {
	if len(pairs) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(pairs))
	for _, pair := range pairs {
		key, value, ok := strings.Cut(pair, "=")
		if !ok || key == "" {
			return nil, fmt.Errorf("env must be KEY=VALUE, got %q", pair)
		}
		out[key] = value
	}
	return out, nil
}

func httpServeHITL(ctx context.Context, addr string, host *mcp.Host) error {
	return serveHandler(ctx, addr, host.HITL.Handler())
}

func serveHandler(ctx context.Context, addr string, handler http.Handler) error {
	srv := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Shutdown(context.Background())
	}()
	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
