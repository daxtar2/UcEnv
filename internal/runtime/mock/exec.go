package mock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pentest-control-env/pce/internal/runtime"
)

const (
	defaultExecTimeout = 60 * time.Second
	defaultMaxOutByte  = 256 * 1024
)

func (p *Provider) Exec(ctx context.Context, id runtime.SandboxID, req runtime.ExecReq) (*runtime.ExecResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Command) == "" {
		return nil, errors.New("mock: command is empty")
	}
	if req.Timeout < 0 {
		return nil, errors.New("mock: negative timeout")
	}
	if req.MaxOutByte < 0 {
		return nil, errors.New("mock: negative max output")
	}
	timeout := req.Timeout
	if timeout == 0 {
		timeout = defaultExecTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	var (
		work     string
		env      map[string]string
		pauseCtx context.Context
		life     context.Context
	)
	err := p.withLive(runCtx, id, func(sb *sandbox) error {
		work = effectiveWorkDir(sb.spec.WorkDir, req.WorkDir)
		env = mergeEnv(sb.spec.Env, req.Env)
		pauseCtx = sb.pauseCtx
		life = sb.life
		return nil
	})
	if err != nil {
		return finishExec(start, req, nil, err)
	}
	res, err := p.dispatch(runCtx, pauseCtx, life, id, work, env, req)
	return finishExec(start, req, res, err)
}

func finishExec(start time.Time, req runtime.ExecReq, res *runtime.ExecResult, err error) (*runtime.ExecResult, error) {
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			res = &runtime.ExecResult{ExitCode: 124, TimedOut: true, Stderr: "timed out\n"}
			err = nil
		} else {
			return nil, err
		}
	}
	if res == nil {
		res = &runtime.ExecResult{}
	}
	res.DurationMs = time.Since(start).Milliseconds()
	applyTruncation(res, req.MaxOutByte)
	return res, nil
}

func applyTruncation(res *runtime.ExecResult, max int64) {
	if max <= 0 {
		max = defaultMaxOutByte
	}
	if int64(len(res.Stdout)) > max {
		res.Stdout = res.Stdout[:max]
		res.Truncated = true
	}
	if int64(len(res.Stderr)) > max {
		res.Stderr = res.Stderr[:max]
		res.Truncated = true
	}
}

func (p *Provider) dispatch(ctx, pause, life context.Context, id runtime.SandboxID, work string, env map[string]string, req runtime.ExecReq) (*runtime.ExecResult, error) {
	switch commandName(req.Command) {
	case "echo":
		return okOut(echo(req.Args)), nil
	case "printf":
		out, err := printfCmd(req.Args)
		if err != nil {
			return failOut(1, err.Error()), nil
		}
		return okOut(out), nil
	case "true":
		return okOut(""), nil
	case "false":
		return &runtime.ExecResult{ExitCode: 1}, nil
	case "pwd":
		return okOut(work + "\n"), nil
	case "uname":
		return okOut(uname(req.Args)), nil
	case "id":
		return okOut("uid=0(root) gid=0(root) groups=0(root)\n"), nil
	case "env":
		return okOut(formatEnv(env)), nil
	case "sleep":
		return p.doSleep(ctx, pause, life, req)
	case "ls":
		return p.cmdLs(ctx, id, work, req.Args)
	case "cat":
		return p.cmdCat(ctx, id, work, req.Args)
	case "mkdir":
		return p.cmdMkdir(ctx, id, work, req.Args)
	case "rm":
		return p.cmdRm(ctx, id, work, req.Args)
	case "touch":
		return p.cmdTouch(ctx, id, work, req.Args)
	case "cp":
		return p.cmdCp(ctx, id, work, req.Args)
	case "mv":
		return p.cmdMv(ctx, id, work, req.Args)
	case "sh", "bash":
		return p.runShell(ctx, pause, life, id, work, env, req.Args)
	default:
		return failOut(127, commandName(req.Command)+": command not found"), nil
	}
}

func (p *Provider) doSleep(ctx, pause, life context.Context, req runtime.ExecReq) (*runtime.ExecResult, error) {
	if len(req.Args) != 1 {
		return failOut(1, "sleep: missing operand"), nil
	}
	d, err := parseSleep(req.Args[0])
	if err != nil || d < 0 {
		return failOut(1, "sleep: invalid duration"), nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	case <-pause.Done():
	case <-life.Done():
	}
	if life.Err() != nil {
		return nil, ErrDestroyed
	}
	if pause.Err() != nil {
		return nil, ErrPaused
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return okOut(""), nil
}

func (p *Provider) runShell(ctx, pause, life context.Context, id runtime.SandboxID, work string, env map[string]string, args []string) (*runtime.ExecResult, error) {
	if len(args) < 2 || args[0] != "-c" {
		return failOut(1, "sh: only -c is supported"), nil
	}
	tokens, err := splitArgs(args[1])
	if err != nil {
		return failOut(1, "sh: "+err.Error()), nil
	}
	if len(tokens) == 0 {
		return okOut(""), nil
	}
	for _, tok := range tokens {
		switch tok {
		case "|", "&&", "||", ";":
			return failOut(1, "sh: unsupported syntax"), nil
		}
	}
	argv, redir, err := splitRedirect(tokens)
	if err != nil {
		return failOut(1, "sh: "+err.Error()), nil
	}
	if len(argv) == 0 {
		return failOut(1, "sh: missing command"), nil
	}
	res, err := p.dispatch(ctx, pause, life, id, work, env, runtime.ExecReq{
		Command: argv[0],
		Args:    argv[1:],
	})
	if err != nil || res == nil || redir == nil {
		return res, err
	}
	if werr := p.writeRedirect(ctx, id, work, redir, res.Stdout); werr != nil {
		if isStateErr(werr) {
			return nil, werr
		}
		return failOut(1, "sh: "+werr.Error()), nil
	}
	res.Stdout = ""
	return res, nil
}

type redirect struct {
	append bool
	path   string
}

func (p *Provider) writeRedirect(ctx context.Context, id runtime.SandboxID, work string, redir *redirect, data string) error {
	full := resolvePath(work, redir.path)
	return p.withLive(ctx, id, func(sb *sandbox) error {
		payload := []byte(data)
		perm := uint32(0o644)
		if redir.append {
			existing, err := sb.fs.readFile(full, 0)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err == nil {
				payload = append(append([]byte{}, existing...), payload...)
			}
		}
		return sb.fs.writeFile(full, payload, perm)
	})
}

func (p *Provider) cmdLs(ctx context.Context, id runtime.SandboxID, work string, args []string) (*runtime.ExecResult, error) {
	flags, rest := splitFlags(args)
	targets := rest
	if len(targets) == 0 {
		targets = []string{work}
	}
	var b strings.Builder
	for _, target := range targets {
		full := resolvePath(work, target)
		var info []runtime.FileInfo
		var single *runtime.FileInfo
		err := p.withLive(ctx, id, func(sb *sandbox) error {
			n, gerr := sb.fs.get(full)
			if gerr != nil {
				return gerr
			}
			if n.mode.IsDir() {
				listed, lerr := sb.fs.listDir(full)
				if lerr != nil {
					return lerr
				}
				info = listed
				return nil
			}
			single = &runtime.FileInfo{
				Name:  path.Base(full),
				Size:  int64(len(n.data)),
				IsDir: false,
				Mode:  n.mode.String(),
			}
			return nil
		})
		if err != nil {
			if isStateErr(err) {
				return nil, err
			}
			return failOut(1, "ls: "+publicErr(err)), nil
		}
		if single != nil {
			b.WriteString(formatLs(*single, flags["l"]))
			continue
		}
		if len(targets) > 1 {
			b.WriteString(full + ":\n")
		}
		for _, fi := range info {
			b.WriteString(formatLs(fi, flags["l"]))
		}
	}
	return okOut(b.String()), nil
}

func formatLs(fi runtime.FileInfo, long bool) string {
	if long {
		return fmt.Sprintf("%s %d %s\n", fi.Mode, fi.Size, fi.Name)
	}
	return fi.Name + "\n"
}

func (p *Provider) cmdCat(ctx context.Context, id runtime.SandboxID, work string, args []string) (*runtime.ExecResult, error) {
	if len(args) == 0 {
		return failOut(1, "cat: missing operand"), nil
	}
	var b strings.Builder
	for _, arg := range args {
		full := resolvePath(work, arg)
		var data []byte
		err := p.withLive(ctx, id, func(sb *sandbox) error {
			d, rerr := sb.fs.readFile(full, 0)
			if rerr != nil {
				return rerr
			}
			data = d
			return nil
		})
		if err != nil {
			if isStateErr(err) {
				return nil, err
			}
			return failOut(1, "cat: "+publicErr(err)), nil
		}
		b.Write(data)
	}
	return okOut(b.String()), nil
}

func (p *Provider) cmdMkdir(ctx context.Context, id runtime.SandboxID, work string, args []string) (*runtime.ExecResult, error) {
	flags, rest := splitFlags(args)
	if len(rest) == 0 {
		return failOut(1, "mkdir: missing operand"), nil
	}
	for _, dir := range rest {
		full := resolvePath(work, dir)
		err := p.withLive(ctx, id, func(sb *sandbox) error {
			if flags["p"] {
				return sb.fs.mkdirAll(full, 0o755)
			}
			return sb.fs.mkdir(full, 0o755)
		})
		if err != nil {
			if isStateErr(err) {
				return nil, err
			}
			return failOut(1, "mkdir: "+publicErr(err)), nil
		}
	}
	return okOut(""), nil
}

func (p *Provider) cmdRm(ctx context.Context, id runtime.SandboxID, work string, args []string) (*runtime.ExecResult, error) {
	flags, rest := splitFlags(args)
	if len(rest) == 0 {
		return failOut(1, "rm: missing operand"), nil
	}
	recursive := flags["r"] || flags["R"]
	force := flags["f"]
	for _, target := range rest {
		full := resolvePath(work, target)
		err := p.withLive(ctx, id, func(sb *sandbox) error {
			return sb.fs.remove(full, recursive, force)
		})
		if err != nil {
			if isStateErr(err) {
				return nil, err
			}
			return failOut(1, "rm: "+publicErr(err)), nil
		}
	}
	return okOut(""), nil
}

func (p *Provider) cmdTouch(ctx context.Context, id runtime.SandboxID, work string, args []string) (*runtime.ExecResult, error) {
	if len(args) == 0 {
		return failOut(1, "touch: missing operand"), nil
	}
	for _, target := range args {
		full := resolvePath(work, target)
		err := p.withLive(ctx, id, func(sb *sandbox) error {
			return sb.fs.touch(full)
		})
		if err != nil {
			if isStateErr(err) {
				return nil, err
			}
			return failOut(1, "touch: "+publicErr(err)), nil
		}
	}
	return okOut(""), nil
}

func (p *Provider) cmdCp(ctx context.Context, id runtime.SandboxID, work string, args []string) (*runtime.ExecResult, error) {
	flags, rest := splitFlags(args)
	if len(rest) != 2 {
		return failOut(1, "cp: expected source and dest"), nil
	}
	src := resolvePath(work, rest[0])
	dst := resolvePath(work, rest[1])
	err := p.withLive(ctx, id, func(sb *sandbox) error {
		return sb.fs.copyPath(src, dst, flags["r"] || flags["R"])
	})
	if err != nil {
		if isStateErr(err) {
			return nil, err
		}
		return failOut(1, "cp: "+publicErr(err)), nil
	}
	return okOut(""), nil
}

func (p *Provider) cmdMv(ctx context.Context, id runtime.SandboxID, work string, args []string) (*runtime.ExecResult, error) {
	if len(args) != 2 {
		return failOut(1, "mv: expected source and dest"), nil
	}
	src := resolvePath(work, args[0])
	dst := resolvePath(work, args[1])
	err := p.withLive(ctx, id, func(sb *sandbox) error {
		return sb.fs.rename(src, dst)
	})
	if err != nil {
		if isStateErr(err) {
			return nil, err
		}
		return failOut(1, "mv: "+publicErr(err)), nil
	}
	return okOut(""), nil
}

func commandName(command string) string {
	command = strings.TrimSpace(command)
	if command == "" {
		return ""
	}
	return path.Base(command)
}

func effectiveWorkDir(base, req string) string {
	if req == "" {
		return base
	}
	if strings.HasPrefix(req, "/") {
		return path.Clean(req)
	}
	return path.Clean(path.Join(base, req))
}

func resolvePath(work, p string) string {
	if p == "" {
		return work
	}
	if strings.HasPrefix(p, "/") {
		return path.Clean(p)
	}
	return path.Clean(path.Join(work, p))
}

func mergeEnv(specEnv, reqEnv map[string]string) map[string]string {
	env := map[string]string{
		"PATH": "/usr/bin:/bin",
		"HOME": "/root",
		"TERM": "xterm",
	}
	for k, v := range specEnv {
		env[k] = v
	}
	for k, v := range reqEnv {
		env[k] = v
	}
	return env
}

func formatEnv(env map[string]string) string {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(env[k])
		b.WriteByte('\n')
	}
	return b.String()
}

func echo(args []string) string {
	newline := true
	if len(args) > 0 && args[0] == "-n" {
		newline = false
		args = args[1:]
	}
	s := strings.Join(args, " ")
	if newline {
		s += "\n"
	}
	return s
}

func printfCmd(args []string) (string, error) {
	if len(args) == 0 {
		return "", errors.New("printf: missing format")
	}
	format := unescape(args[0])
	rest := make([]any, len(args)-1)
	for i, arg := range args[1:] {
		rest[i] = arg
	}
	if len(rest) == 0 {
		return format, nil
	}
	return fmt.Sprintf(format, rest...), nil
}

func unescape(s string) string {
	const placeholder = "\x00"
	s = strings.ReplaceAll(s, `\\`, placeholder)
	s = strings.ReplaceAll(s, `\n`, "\n")
	s = strings.ReplaceAll(s, `\t`, "\t")
	return strings.ReplaceAll(s, placeholder, `\`)
}

func uname(args []string) string {
	flags, _ := splitFlags(args)
	switch {
	case flags["a"]:
		return "Linux pce-mock 0.0.1 #1 SMP mock x86_64 GNU/Linux\n"
	case flags["m"]:
		return "x86_64\n"
	default:
		return "Linux\n"
	}
}

func parseSleep(s string) (time.Duration, error) {
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, err
	}
	return time.Duration(f * float64(time.Second)), nil
}

func splitFlags(args []string) (map[string]bool, []string) {
	flags := map[string]bool{}
	var rest []string
	end := false
	for _, arg := range args {
		if !end && arg == "--" {
			end = true
			continue
		}
		if !end && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			if strings.HasPrefix(arg, "--") {
				flags[strings.TrimLeft(arg, "-")] = true
				continue
			}
			for _, r := range arg[1:] {
				flags[string(r)] = true
			}
			continue
		}
		rest = append(rest, arg)
	}
	return flags, rest
}

func splitArgs(s string) ([]string, error) {
	var args []string
	var b strings.Builder
	var quote rune
	quoted := false
	for i := 0; i < len(s); i++ {
		c := rune(s[i])
		switch {
		case quote != 0 && c == quote:
			quote = 0
			quoted = true
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
			quoted = true
		case quote == 0 && (c == ' ' || c == '\t'):
			if b.Len() > 0 || quoted {
				args = append(args, b.String())
				b.Reset()
				quoted = false
			}
		case quote == 0 && c == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		default:
			b.WriteByte(s[i])
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote")
	}
	if b.Len() > 0 || quoted {
		args = append(args, b.String())
	}
	return args, nil
}

func splitRedirect(args []string) ([]string, *redirect, error) {
	for i, arg := range args {
		if arg != ">" && arg != ">>" {
			continue
		}
		if i != len(args)-2 || args[i+1] == "" {
			return nil, nil, errors.New("redirect must be a trailing path")
		}
		return args[:i], &redirect{append: arg == ">>", path: args[i+1]}, nil
	}
	return args, nil, nil
}

func okOut(stdout string) *runtime.ExecResult {
	return &runtime.ExecResult{ExitCode: 0, Stdout: stdout}
}

func failOut(code int, stderr string) *runtime.ExecResult {
	if !strings.HasSuffix(stderr, "\n") {
		stderr += "\n"
	}
	return &runtime.ExecResult{ExitCode: code, Stderr: stderr}
}

func isStateErr(err error) bool {
	return errors.Is(err, ErrPaused) ||
		errors.Is(err, ErrDestroyed) ||
		errors.Is(err, ErrNotFound) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded)
}

func publicErr(err error) string {
	if errors.Is(err, os.ErrNotExist) {
		return "No such file or directory"
	}
	return err.Error()
}
