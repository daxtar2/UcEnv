package mock

import (
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/pentest-control-env/pce/internal/runtime"
)

// memFS is an in-memory filesystem. The Provider mutex guards every access.
type memFS struct {
	root *fsNode
}

type fsNode struct {
	name     string
	mode     os.FileMode
	data     []byte
	children map[string]*fsNode
}

func newMemFS() *memFS {
	return &memFS{
		root: &fsNode{
			name:     "/",
			mode:     os.ModeDir | 0o755,
			children: map[string]*fsNode{},
		},
	}
}

func (n *fsNode) clone() *fsNode {
	cp := &fsNode{
		name: n.name,
		mode: n.mode,
		data: append([]byte(nil), n.data...),
	}
	if n.children != nil {
		cp.children = make(map[string]*fsNode, len(n.children))
		for k, child := range n.children {
			cp.children[k] = child.clone()
		}
	}
	return cp
}

func (fs *memFS) clone() *memFS {
	return &memFS{root: fs.root.clone()}
}

func partsOf(p string) ([]string, error) {
	if strings.Contains(p, "\x00") {
		return nil, fmt.Errorf("invalid path")
	}
	c := path.Clean(p)
	if !strings.HasPrefix(c, "/") {
		return nil, fmt.Errorf("path must be absolute: %s", p)
	}
	if c == "/" {
		return nil, nil
	}
	return strings.Split(c[1:], "/"), nil
}

func (fs *memFS) get(p string) (*fsNode, error) {
	parts, err := partsOf(p)
	if err != nil {
		return nil, err
	}
	cur := fs.root
	acc := "/"
	for _, part := range parts {
		if !cur.mode.IsDir() {
			return nil, fmt.Errorf("%s: not a directory", acc)
		}
		next, ok := cur.children[part]
		if !ok {
			full := path.Join(acc, part)
			return nil, fmt.Errorf("%s: %w", full, os.ErrNotExist)
		}
		cur = next
		acc = path.Join(acc, part)
	}
	return cur, nil
}

func (fs *memFS) mkdirAll(p string, perm os.FileMode) error {
	if perm == 0 {
		perm = 0o755
	}
	parts, err := partsOf(p)
	if err != nil {
		return err
	}
	cur := fs.root
	for _, part := range parts {
		next, ok := cur.children[part]
		if !ok {
			next = &fsNode{
				name:     part,
				mode:     os.ModeDir | perm.Perm(),
				children: map[string]*fsNode{},
			}
			cur.children[part] = next
		} else if !next.mode.IsDir() {
			return fmt.Errorf("%s: not a directory", part)
		}
		cur = next
	}
	return nil
}

func (fs *memFS) mkdir(p string, perm os.FileMode) error {
	c := path.Clean(p)
	if c == "/" {
		return fmt.Errorf("file exists")
	}
	parentPath, base := path.Split(c)
	parent, err := fs.get(parentPath)
	if err != nil {
		return err
	}
	if !parent.mode.IsDir() {
		return fmt.Errorf("%s: not a directory", parentPath)
	}
	if _, ok := parent.children[base]; ok {
		return fmt.Errorf("file exists")
	}
	if perm == 0 {
		perm = 0o755
	}
	parent.children[base] = &fsNode{
		name:     base,
		mode:     os.ModeDir | perm.Perm(),
		children: map[string]*fsNode{},
	}
	return nil
}

func (fs *memFS) writeFile(p string, data []byte, perm uint32) error {
	c := path.Clean(p)
	if c == "/" {
		return fmt.Errorf("%s: is a directory", c)
	}
	parentPath, base := path.Split(c)
	parent, err := fs.get(parentPath)
	if err != nil {
		return err
	}
	if !parent.mode.IsDir() {
		return fmt.Errorf("%s: not a directory", parentPath)
	}
	mode := os.FileMode(perm & 0o777)
	if mode == 0 {
		mode = 0o644
	}
	buf := make([]byte, len(data))
	copy(buf, data)
	if existing, ok := parent.children[base]; ok {
		if existing.mode.IsDir() {
			return fmt.Errorf("%s: is a directory", c)
		}
		existing.data = buf
		existing.mode = mode
		return nil
	}
	parent.children[base] = &fsNode{name: base, mode: mode, data: buf}
	return nil
}

func (fs *memFS) readFile(p string, maxBytes int64) ([]byte, error) {
	n, err := fs.get(p)
	if err != nil {
		return nil, err
	}
	if n.mode.IsDir() {
		return nil, fmt.Errorf("%s: is a directory", path.Clean(p))
	}
	end := len(n.data)
	if maxBytes > 0 && int64(end) > maxBytes {
		end = int(maxBytes)
	}
	out := make([]byte, end)
	copy(out, n.data[:end])
	return out, nil
}

func (fs *memFS) listDir(p string) ([]runtime.FileInfo, error) {
	n, err := fs.get(p)
	if err != nil {
		return nil, err
	}
	if !n.mode.IsDir() {
		return nil, fmt.Errorf("%s: not a directory", path.Clean(p))
	}
	names := make([]string, 0, len(n.children))
	for name := range n.children {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]runtime.FileInfo, 0, len(names))
	for _, name := range names {
		child := n.children[name]
		size := int64(len(child.data))
		if child.mode.IsDir() {
			size = 0
		}
		out = append(out, runtime.FileInfo{
			Name:  name,
			Size:  size,
			IsDir: child.mode.IsDir(),
			Mode:  child.mode.String(),
		})
	}
	return out, nil
}

func (fs *memFS) remove(p string, recursive, force bool) error {
	c := path.Clean(p)
	if c == "/" {
		return fmt.Errorf("refusing to remove /")
	}
	parent, err := fs.get(path.Dir(c))
	if err != nil {
		if force && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	base := path.Base(c)
	child, ok := parent.children[base]
	if !ok {
		if force {
			return nil
		}
		return fmt.Errorf("%s: %w", c, os.ErrNotExist)
	}
	if child.mode.IsDir() && !recursive {
		return fmt.Errorf("%s: is a directory", c)
	}
	delete(parent.children, base)
	return nil
}

func (fs *memFS) touch(p string) error {
	n, err := fs.get(p)
	if err == nil {
		if n.mode.IsDir() {
			return fmt.Errorf("%s: is a directory", path.Clean(p))
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return fs.writeFile(p, nil, 0o644)
}

func (fs *memFS) copyPath(src, dst string, recursive bool) error {
	src = path.Clean(src)
	dst = path.Clean(dst)
	sn, err := fs.get(src)
	if err != nil {
		return err
	}
	if sn.mode.IsDir() {
		if !recursive {
			return fmt.Errorf("%s: is a directory", src)
		}
		if dst == src || strings.HasPrefix(dst, src+"/") {
			return fmt.Errorf("cannot copy a directory into itself")
		}
		if dn, derr := fs.get(dst); derr == nil && dn.mode.IsDir() {
			dst = path.Join(dst, path.Base(src))
		}
		return fs.copyDir(src, dst)
	}
	if dn, derr := fs.get(dst); derr == nil && dn.mode.IsDir() {
		dst = path.Join(dst, path.Base(src))
	}
	return fs.writeFile(dst, sn.data, uint32(sn.mode.Perm()))
}

func (fs *memFS) copyDir(src, dst string) error {
	sn, err := fs.get(src)
	if err != nil {
		return err
	}
	if err := fs.mkdirAll(dst, sn.mode.Perm()); err != nil {
		return err
	}
	names := make([]string, 0, len(sn.children))
	for name := range sn.children {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := fs.copyPath(path.Join(src, name), path.Join(dst, name), true); err != nil {
			return err
		}
	}
	return nil
}

func (fs *memFS) rename(src, dst string) error {
	src = path.Clean(src)
	dst = path.Clean(dst)
	if src == "/" {
		return fmt.Errorf("refusing to move /")
	}
	if src == dst {
		return nil
	}
	sn, err := fs.get(src)
	if err != nil {
		return err
	}
	if sn.mode.IsDir() && (dst == src || strings.HasPrefix(dst, src+"/")) {
		return fmt.Errorf("cannot move a directory into itself")
	}
	if dn, derr := fs.get(dst); derr == nil && dn.mode.IsDir() {
		dst = path.Join(dst, path.Base(src))
		if sn.mode.IsDir() && (dst == src || strings.HasPrefix(dst, src+"/")) {
			return fmt.Errorf("cannot move a directory into itself")
		}
	}
	parent, err := fs.get(path.Dir(dst))
	if err != nil {
		return err
	}
	if !parent.mode.IsDir() {
		return fmt.Errorf("%s: not a directory", path.Dir(dst))
	}
	base := path.Base(dst)
	if existing, ok := parent.children[base]; ok && existing.mode.IsDir() {
		return fmt.Errorf("%s: is a directory", dst)
	}
	srcParent, err := fs.get(path.Dir(src))
	if err != nil {
		return err
	}
	delete(srcParent.children, path.Base(src))
	sn.name = base
	parent.children[base] = sn
	return nil
}
