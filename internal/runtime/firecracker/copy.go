//go:build linux

package firecracker

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// CopyRootFS creates an independent CoW or sparse copy of a rootfs image.
// reflink is tried first. The source is never opened for write.
func CopyRootFS(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	_ = os.Remove(dst)
	if err := exec.Command("cp", "--reflink=always", "--", src, dst).Run(); err == nil {
		return ensureDistinct(src, dst)
	}
	if err := exec.Command("cp", "--sparse=always", "--", src, dst).Run(); err != nil {
		return fmt.Errorf("sparse copy %s: %w", dst, err)
	}
	return ensureDistinct(src, dst)
}

func ensureDistinct(src, dst string) error {
	a, err := os.Stat(src)
	if err != nil {
		return err
	}
	b, err := os.Stat(dst)
	if err != nil {
		return err
	}
	if os.SameFile(a, b) {
		return errors.New("rootfs copy aliased the base image")
	}
	return nil
}

func isExt4(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [2]byte
	if _, err := f.ReadAt(magic[:], 0x438); err != nil {
		return false
	}
	return binary.LittleEndian.Uint16(magic[:]) == 0xEF53
}
