package main

import (
	"context"
	"net"

	"github.com/pentest-control-env/pce/internal/runtime"
)

func serve(ctx context.Context, ln net.Listener, agent *agent) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = runtime.Serve(ctx, c, agent.handle)
		}(conn)
	}
}
