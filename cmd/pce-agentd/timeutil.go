package main

import (
	"errors"
	"net"
	"os"
	"time"
)

func deadlineFromMs(ms int64) time.Time {
	return time.Now().Add(time.Duration(ms) * time.Millisecond)
}

func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return errors.Is(err, os.ErrDeadlineExceeded)
}
