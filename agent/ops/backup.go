package ops

// Backups with restic (https://restic.net): encrypted, deduplicated and
// incremental. These ops run in the privileged helper because a backup
// must read every file; they are controller-only and need allow_backup in
// the node's own policy. Restores write only inside restore_roots.
//
// The repository password and storage credentials arrive with each request
// and are passed to restic in its environment (never on the command line,
// never logged, never stored on the node). An interrupted backup leaves no
// snapshot. A retry re-reads every file; data from the interrupted run is
// reused only where restic had already written an index for it (it does so
// periodically during long backups), otherwise it is uploaded again and the
// leftover is removed by the next prune (never, on append-only targets).

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func init() {
	streams["backup.run"] = backupRun
	streams["backup.restore"] = backupRestore
	streams["backup.check"] = backupCheck
	rpcs["backup.snapshots"] = backupSnapshots
	rpcs["backup.ls"] = backupLs
	rpcs["backup.forget"] = backupForget
}

// resticCommand is replaceable in tests.
var resticCommand = "restic"

// RepoConfig is what the controller sends for one operation.
type RepoConfig struct {
	Repository string            `json:"repository"`
	Password   string            `json:"password"`
	Env        map[string]string `json:"env,omitempty"`
}

// Storage credential variables restic and rclone read; nothing else from
// the request reaches the process environment.
var repoEnvAllow = map[string]bool{
	"AWS_ACCESS_KEY_ID": true, "AWS_SECRET_ACCESS_KEY": true, "AWS_DEFAULT_REGION": true, "AWS_SESSION_TOKEN": true,
	"B2_ACCOUNT_ID": true, "B2_ACCOUNT_KEY": true,
	"AZURE_ACCOUNT_NAME": true, "AZURE_ACCOUNT_KEY": true, "AZURE_ACCOUNT_SAS": true,
	"GOOGLE_PROJECT_ID": true, "GOOGLE_ACCESS_TOKEN": true,
	"RESTIC_REST_USERNAME": true, "RESTIC_REST_PASSWORD": true,
	"RCLONE_CONFIG_PASS": true,
}

var (
	sftpShortRE = regexp.MustCompile(`^sftp:([A-Za-z0-9._-]+@)?[A-Za-z0-9][A-Za-z0-9.-]*:[^\s]*$`)
	snapIDRE    = regexp.MustCompile(`^([0-9a-f]{8,64}|latest)$`)
	rcloneRE    = regexp.MustCompile(`^rclone:[A-Za-z0-9_][A-Za-z0-9_-]*:[^\s]*$`)
)

// ValidateRepo accepts restic repository strings of the supported kinds and
// refuses anything that could become an option to a helper program.
func (c *RepoConfig) Validate() error {
	r := c.Repository
	if len(r) == 0 || len(r) > 1024 || strings.ContainsAny(r, "\x00\r\n") {
		return errors.New("invalid repository")
	}
	if len(c.Password) < 12 || len(c.Password) > 1024 {
		return errors.New("repository password must be 12-1024 characters")
	}
	if len(c.Env) > 16 {
		return errors.New("too many credential variables")
	}
	for k, v := range c.Env {
		if !repoEnvAllow[k] || len(v) > 4096 || strings.ContainsAny(v, "\x00\r\n") {
			return fmt.Errorf("credential variable %q is not allowed", k)
		}
	}
	switch {
	case strings.HasPrefix(r, "/"):
		if filepath.Clean(r) != r {
			return errors.New("local repository path must be clean and absolute")
		}
		return nil
	case strings.HasPrefix(r, "sftp://"):
		u, err := url.Parse(r)
		if err != nil || u.Hostname() == "" || strings.HasPrefix(u.Hostname(), "-") || (u.User != nil && strings.HasPrefix(u.User.Username(), "-")) {
			return errors.New("invalid sftp repository")
		}
		if _, set := u.User.Password(); set {
			return errors.New("put no password in the sftp URL; use SSH keys")
		}
		return nil
	case strings.HasPrefix(r, "sftp:"):
		if !sftpShortRE.MatchString(r) {
			return errors.New("invalid sftp repository")
		}
		return nil
	case strings.HasPrefix(r, "rclone:"):
		if !rcloneRE.MatchString(r) {
			return errors.New("invalid rclone repository (rclone:remote:path)")
		}
		return nil
	}
	for _, p := range []string{"rest:https://", "rest:http://", "s3:", "b2:", "azure:", "gs:", "swift:"} {
		if strings.HasPrefix(r, p) && len(r) > len(p) {
			if strings.HasPrefix(r, "rest:http://") {
				u, err := url.Parse(strings.TrimPrefix(r, "rest:"))
				if err != nil || !isLoopbackOrPrivateHost(u.Hostname()) {
					return errors.New("rest: repositories must use https unless they are on a private network")
				}
			}
			return nil
		}
	}
	return errors.New("unsupported repository type (local path, sftp:, rest:, s3:, b2:, azure:, gs:, swift:, rclone:)")
}

func isLoopbackOrPrivateHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate())
}

func (c *RepoConfig) env() []string {
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/root",
		"RESTIC_REPOSITORY=" + c.Repository,
		"RESTIC_PASSWORD=" + c.Password,
		"RESTIC_CACHE_DIR=/var/cache/raynodes-restic",
		"RESTIC_PROGRESS_FPS=0.5",
		// Bound restic's CPU and memory so backups cannot starve the node.
		"GOMAXPROCS=2",
		"GOMEMLIMIT=1GiB",
	}
	for k, v := range c.Env {
		if repoEnvAllow[k] {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func restic(ctx context.Context, c *RepoConfig, args ...string) *exec.Cmd {
	name, argv := resticCommand, args
	if p, err := exec.LookPath("nice"); err == nil && resticCommand == "restic" {
		name, argv = p, append([]string{"-n", "10", "restic"}, args...)
	}
	cmd := exec.CommandContext(ctx, name, argv...)
	cmd.Env = c.env()
	cmd.WaitDelay = 10 * time.Second
	return cmd
}

// runRestic runs a short restic command and returns stdout.
func runRestic(ctx context.Context, c *RepoConfig, args ...string) ([]byte, error) {
	var out, errb bytes.Buffer
	cmd := restic(ctx, c, args...)
	cmd.Stdout = &limitedBuf{b: &out, n: 32 << 20}
	cmd.Stderr = &limitedBuf{b: &errb, n: 64 << 10}
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, errors.New("restic is not installed on this node (apt install restic)")
		}
		return nil, fmt.Errorf("restic %s: %s", args[0], resticErr(errb.String(), err))
	}
	return out.Bytes(), nil
}

type limitedBuf struct {
	b *bytes.Buffer
	n int
}

func (l *limitedBuf) Write(p []byte) (int, error) {
	if room := l.n - l.b.Len(); room > 0 {
		if len(p) > room {
			l.b.Write(p[:room])
		} else {
			l.b.Write(p)
		}
	}
	return len(p), nil
}

// resticErr returns restic's last meaningful stderr line, with anything
// that looks like a credential removed.
func resticErr(stderr string, err error) string {
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l != "" && !strings.HasPrefix(l, "{") {
			if len(l) > 300 {
				l = l[:300]
			}
			return l
		}
	}
	return err.Error()
}

// ensureRepo initialises the repository if it does not exist yet.
func ensureRepo(ctx context.Context, c *RepoConfig) (created bool, err error) {
	var errb bytes.Buffer
	cmd := restic(ctx, c, "cat", "config")
	cmd.Stdout, cmd.Stderr = io.Discard, &limitedBuf{b: &errb, n: 64 << 10}
	err = cmd.Run()
	if err == nil {
		return false, nil
	}
	if errors.Is(err, exec.ErrNotFound) {
		return false, errors.New("restic is not installed on this node (apt install restic)")
	}
	msg := errb.String()
	var ee *exec.ExitError
	notExist := (errors.As(err, &ee) && ee.ExitCode() == 10) ||
		strings.Contains(msg, "Is there a repository at the following location") ||
		strings.Contains(msg, "repository does not exist") || strings.Contains(msg, "unable to open config file")
	if !notExist {
		return false, fmt.Errorf("cannot open repository: %s", resticErr(msg, err))
	}
	if _, err := runRestic(ctx, c, "init"); err != nil {
		return false, err
	}
	return true, nil
}

// frame is one line of the stream protocol: progress, then a final result.
type BackupFrame struct {
	P      float64         `json:"p,omitempty"`
	D      string          `json:"d,omitempty"`
	Done   bool            `json:"done,omitempty"`
	Error  string          `json:"error,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

type frameWriter struct {
	enc *json.Encoder
}

func (f *frameWriter) send(fr BackupFrame) error { return f.enc.Encode(fr) }

// streamCtx cancels when the controller closes the stream (job cancelled).
func streamCtx(ctx context.Context, conn net.Conn) (context.Context, context.CancelFunc) {
	cctx, cancel := context.WithCancel(ctx)
	go func() {
		io.Copy(io.Discard, conn)
		cancel()
	}()
	return cctx, cancel
}

type BackupArgs struct {
	Repo        RepoConfig `json:"repo"`
	Paths       []string   `json:"paths"`
	Excludes    []string   `json:"excludes,omitempty"`
	LimitUpKiB  int        `json:"limit_upload_kib,omitempty"`
	Compression string     `json:"compression,omitempty"` // auto | max | off
	Tag         string     `json:"tag,omitempty"`
	Dumps       []DBDump   `json:"dumps,omitempty"`
}

// Validate checks the arguments as the node will (the controller checks
// plans before saving them).
func (a *BackupArgs) Validate() error { return a.validate() }

var tagRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

func (a *BackupArgs) validate() error {
	if err := a.Repo.Validate(); err != nil {
		return err
	}
	if len(a.Paths) == 0 || len(a.Paths) > 64 {
		return errors.New("1-64 paths to back up")
	}
	for _, p := range a.Paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\x00\r\n") {
			return fmt.Errorf("path %q must be clean and absolute", p)
		}
	}
	if len(a.Excludes) > 200 {
		return errors.New("at most 200 exclude patterns")
	}
	for _, x := range a.Excludes {
		if x == "" || len(x) > 512 || strings.ContainsAny(x, "\x00\r\n") || strings.HasPrefix(x, "-") {
			return fmt.Errorf("invalid exclude pattern %q", x)
		}
	}
	if a.LimitUpKiB < 0 || a.LimitUpKiB > 10<<20 {
		return errors.New("invalid upload limit")
	}
	switch a.Compression {
	case "", "auto", "max", "off":
	default:
		return errors.New("compression must be auto, max or off")
	}
	if a.Tag != "" && !tagRE.MatchString(a.Tag) {
		return errors.New("invalid tag")
	}
	if len(a.Dumps) > 20 {
		return errors.New("at most 20 database dumps")
	}
	seen := map[string]bool{}
	for i := range a.Dumps {
		if err := a.Dumps[i].Validate(); err != nil {
			return err
		}
		k := a.Dumps[i].Container + "/" + a.Dumps[i].Engine
		if seen[k] {
			return errors.New("the same database is dumped twice")
		}
		seen[k] = true
	}
	return nil
}

type resticStatus struct {
	MessageType string  `json:"message_type"`
	PercentDone float64 `json:"percent_done"`
	TotalFiles  int64   `json:"total_files"`
	FilesDone   int64   `json:"files_done"`
	TotalBytes  int64   `json:"total_bytes"`
	BytesDone   int64   `json:"bytes_done"`
	SecondsLeft int64   `json:"seconds_remaining"`
	// summary
	SnapshotID          string  `json:"snapshot_id"`
	FilesNew            int64   `json:"files_new"`
	FilesChanged        int64   `json:"files_changed"`
	FilesUnmodified     int64   `json:"files_unmodified"`
	DataAdded           int64   `json:"data_added"`
	TotalFilesProcessed int64   `json:"total_files_processed"`
	TotalBytesProcessed int64   `json:"total_bytes_processed"`
	TotalDuration       float64 `json:"total_duration"`
	// error
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
	Item string `json:"item"`
}

type BackupResult struct {
	SnapshotID     string  `json:"snapshot_id"`
	Created        bool    `json:"repository_created"`
	FilesNew       int64   `json:"files_new"`
	FilesChanged   int64   `json:"files_changed"`
	FilesUnchanged int64   `json:"files_unmodified"`
	DataAdded      int64   `json:"data_added"`
	Files          int64   `json:"total_files"`
	Bytes          int64   `json:"total_bytes"`
	Seconds        float64 `json:"seconds"`
	Warnings       int     `json:"warnings"`
}

func backupRun(ctx context.Context, e *Executor, raw json.RawMessage) (any, func(net.Conn) error, error) {
	if err := requireLinux(); err != nil {
		return nil, nil, err
	}
	var a BackupArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if err := a.validate(); err != nil {
		return nil, nil, err
	}
	if err := dumpsAllowed(e, &a); err != nil {
		return nil, nil, err
	}
	return nil, func(conn net.Conn) error {
		ctx, cancel := streamCtx(ctx, conn)
		defer cancel()
		fw := &frameWriter{json.NewEncoder(conn)}
		res, err := doBackup(ctx, &a, func(p float64, d string) { fw.send(BackupFrame{P: p, D: d}) })
		if err != nil {
			return fw.send(BackupFrame{Done: true, Error: err.Error()})
		}
		b, _ := json.Marshal(res)
		return fw.send(BackupFrame{Done: true, Result: b})
	}, nil
}

func doBackup(ctx context.Context, a *BackupArgs, progress func(float64, string)) (*BackupResult, error) {
	os.MkdirAll("/var/cache/raynodes-restic", 0o700)
	if len(a.Dumps) > 0 {
		dir, err := runDumps(ctx, a.Tag, a.Dumps, func(d string) { progress(0, d) })
		if err != nil {
			return nil, err
		}
		a.Paths = append(append([]string{}, a.Paths...), dir)
	}
	progress(0, "opening repository")
	created, err := ensureRepo(ctx, &a.Repo)
	if err != nil {
		return nil, err
	}
	// Remove locks left by an interrupted run of this node (restic only
	// removes stale locks). Fails harmlessly on append-only servers.
	runRestic(ctx, &a.Repo, "unlock")
	host, _ := os.Hostname()
	args := []string{"backup", "--json", "--tag", "raynodes", "--host", host}
	if a.Tag != "" {
		args = append(args, "--tag", a.Tag)
	}
	for _, x := range a.Excludes {
		args = append(args, "--exclude", x)
	}
	if a.LimitUpKiB > 0 {
		args = append(args, "--limit-upload", strconv.Itoa(a.LimitUpKiB))
	}
	if a.Compression != "" && a.Compression != "auto" {
		args = append(args, "--compression", a.Compression)
	}
	args = append(args, "--")
	args = append(args, a.Paths...)
	cmd := restic(ctx, &a.Repo, args...)
	var errb bytes.Buffer
	cmd.Stderr = &limitedBuf{b: &errb, n: 256 << 10}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	res := &BackupResult{Created: created}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var st resticStatus
		if json.Unmarshal(sc.Bytes(), &st) != nil {
			continue
		}
		switch st.MessageType {
		case "status":
			progress(st.PercentDone, fmt.Sprintf("%d/%d files, %s of %s", st.FilesDone, st.TotalFiles, humanBytes(st.BytesDone), humanBytes(st.TotalBytes)))
		case "error":
			res.Warnings++
		case "summary":
			res.SnapshotID, res.FilesNew, res.FilesChanged, res.FilesUnchanged = st.SnapshotID, st.FilesNew, st.FilesChanged, st.FilesUnmodified
			res.DataAdded, res.Files, res.Bytes, res.Seconds = st.DataAdded, st.TotalFilesProcessed, st.TotalBytesProcessed, st.TotalDuration
		}
	}
	err = cmd.Wait()
	if ctx.Err() != nil {
		return nil, errors.New("backup cancelled; no snapshot was created")
	}
	var ee *exec.ExitError
	// Exit code 3: snapshot created but some files could not be read.
	if err != nil && !(errors.As(err, &ee) && ee.ExitCode() == 3 && res.SnapshotID != "") {
		return nil, fmt.Errorf("backup failed: %s", resticErr(errb.String(), err))
	}
	if res.SnapshotID == "" {
		return nil, errors.New("restic reported no snapshot")
	}
	progress(1, "snapshot "+res.SnapshotID[:min(8, len(res.SnapshotID))]+" saved")
	return res, nil
}

func humanBytes(n int64) string {
	const u = 1024
	if n < u {
		return fmt.Sprintf("%d B", n)
	}
	d, e := float64(n), 0
	for d >= u && e < 5 {
		d /= u
		e++
	}
	return fmt.Sprintf("%.1f %ciB", d, "KMGTP"[e-1])
}

type Snapshot struct {
	ID       string    `json:"id"`
	ShortID  string    `json:"short_id"`
	Time     time.Time `json:"time"`
	Hostname string    `json:"hostname"`
	Paths    []string  `json:"paths"`
	Tags     []string  `json:"tags"`
	Summary  *struct {
		TotalFiles int64 `json:"total_files_processed"`
		TotalBytes int64 `json:"total_bytes_processed"`
		DataAdded  int64 `json:"data_added"`
	} `json:"summary,omitempty"`
}

func backupSnapshots(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	if err := requireLinux(); err != nil {
		return nil, err
	}
	var a struct {
		Repo RepoConfig `json:"repo"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := a.Repo.Validate(); err != nil {
		return nil, err
	}
	out, err := runRestic(ctx, &a.Repo, "snapshots", "--json", "--no-lock")
	if err != nil {
		return nil, err
	}
	var snaps []Snapshot
	if err := json.Unmarshal(out, &snaps); err != nil {
		return nil, errors.New("unreadable snapshot list")
	}
	if len(snaps) > 5000 {
		snaps = snaps[len(snaps)-5000:]
	}
	if snaps == nil {
		snaps = []Snapshot{}
	}
	return snaps, nil
}

type SnapEntry struct {
	Name  string    `json:"name"`
	Path  string    `json:"path"`
	Type  string    `json:"type"`
	Size  int64     `json:"size"`
	Mode  uint32    `json:"mode"`
	MTime time.Time `json:"mtime"`
}

const maxLsEntries = 5000

func backupLs(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	if err := requireLinux(); err != nil {
		return nil, err
	}
	var a struct {
		Repo     RepoConfig `json:"repo"`
		Snapshot string     `json:"snapshot"`
		Dir      string     `json:"dir"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := a.Repo.Validate(); err != nil {
		return nil, err
	}
	if !snapIDRE.MatchString(a.Snapshot) {
		return nil, errors.New("invalid snapshot id")
	}
	if a.Dir == "" {
		a.Dir = "/"
	}
	if !filepath.IsAbs(a.Dir) || filepath.Clean(a.Dir) != a.Dir {
		return nil, errors.New("invalid directory")
	}
	cmd := restic(ctx, &a.Repo, "ls", "--json", "--no-lock", a.Snapshot, "--", a.Dir)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var errb bytes.Buffer
	cmd.Stderr = &limitedBuf{b: &errb, n: 64 << 10}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	entries := []SnapEntry{}
	truncated := false
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var en struct {
			StructType string    `json:"struct_type"`
			Name       string    `json:"name"`
			Path       string    `json:"path"`
			Type       string    `json:"type"`
			Size       int64     `json:"size"`
			Mode       uint32    `json:"mode"`
			MTime      time.Time `json:"mtime"`
		}
		if json.Unmarshal(sc.Bytes(), &en) != nil || en.StructType != "node" {
			continue
		}
		// Only direct children of Dir (older restic lists recursively).
		if filepath.Dir(en.Path) != a.Dir || en.Path == a.Dir {
			continue
		}
		if len(entries) >= maxLsEntries {
			truncated = true
			break
		}
		entries = append(entries, SnapEntry{Name: en.Name, Path: en.Path, Type: en.Type, Size: en.Size, Mode: en.Mode, MTime: en.MTime})
	}
	if truncated {
		cmd.Process.Kill()
	}
	if err := cmd.Wait(); err != nil && !truncated {
		return nil, fmt.Errorf("restic ls: %s", resticErr(errb.String(), err))
	}
	return map[string]any{"entries": entries, "truncated": truncated}, nil
}

type RestoreArgs struct {
	Repo     RepoConfig `json:"repo"`
	Snapshot string     `json:"snapshot"`
	Include  []string   `json:"include,omitempty"` // paths inside the snapshot; empty = all
	Target   string     `json:"target"`
}

// restoreTarget checks the target is strictly inside a restore root, that
// no component of its parent is a symbolic link, that the parent can only be
// written by root (so the path cannot be swapped during the restore), and
// that the target is new or an empty real directory.
func restoreTarget(roots []string, target string) error {
	if !filepath.IsAbs(target) || filepath.Clean(target) != target {
		return errors.New("target must be a clean absolute path")
	}
	inside := false
	for _, r := range roots {
		if rr, err := filepath.EvalSymlinks(r); err == nil && rr == r && r != "/" && strings.HasPrefix(target, r+"/") {
			inside = true
		}
	}
	if !inside {
		return errors.New("restores may only write inside this node's restore_roots (node policy)")
	}
	parent := filepath.Dir(target)
	if rp, err := filepath.EvalSymlinks(parent); err != nil || rp != parent {
		return errors.New("the target's parent must exist and contain no symbolic links")
	}
	if fi, err := os.Stat(parent); err != nil || !rootOnlyWritable(fi) {
		return errors.New("the target's parent directory must be owned by root and not writable by others")
	}
	if fi, err := os.Lstat(target); err == nil {
		if !fi.IsDir() {
			return errors.New("target exists and is not a directory")
		}
		if ents, _ := os.ReadDir(target); len(ents) > 0 {
			return errors.New("target directory is not empty")
		}
	}
	return nil
}

func backupRestore(ctx context.Context, e *Executor, raw json.RawMessage) (any, func(net.Conn) error, error) {
	if err := requireLinux(); err != nil {
		return nil, nil, err
	}
	var a RestoreArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if err := a.Repo.Validate(); err != nil {
		return nil, nil, err
	}
	if !snapIDRE.MatchString(a.Snapshot) || a.Snapshot == "latest" {
		return nil, nil, errors.New("invalid snapshot id")
	}
	if len(a.Include) > 64 {
		return nil, nil, errors.New("at most 64 paths")
	}
	for _, p := range a.Include {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\x00\r\n") {
			return nil, nil, fmt.Errorf("invalid path %q", p)
		}
	}
	if err := restoreTarget(e.Policy.RestoreRoots, a.Target); err != nil {
		return nil, nil, err
	}
	return nil, func(conn net.Conn) error {
		ctx, cancel := streamCtx(ctx, conn)
		defer cancel()
		fw := &frameWriter{json.NewEncoder(conn)}
		fw.send(BackupFrame{P: 0, D: "restoring snapshot " + a.Snapshot[:8]})
		if err := os.MkdirAll(a.Target, 0o700); err != nil {
			return fw.send(BackupFrame{Done: true, Error: err.Error()})
		}
		args := []string{"restore", a.Snapshot, "--target", a.Target, "--no-lock"}
		for _, p := range a.Include {
			args = append(args, "--include", p)
		}
		var errb bytes.Buffer
		cmd := restic(ctx, &a.Repo, args...)
		cmd.Stdout, cmd.Stderr = io.Discard, &limitedBuf{b: &errb, n: 64 << 10}
		if err := cmd.Run(); err != nil {
			if ctx.Err() != nil {
				return fw.send(BackupFrame{Done: true, Error: "restore cancelled; the target may hold some files"})
			}
			return fw.send(BackupFrame{Done: true, Error: "restore failed: " + resticErr(errb.String(), err)})
		}
		b, _ := json.Marshal(map[string]string{"target": a.Target})
		return fw.send(BackupFrame{Done: true, P: 1, Result: b})
	}, nil
}

func backupCheck(ctx context.Context, e *Executor, raw json.RawMessage) (any, func(net.Conn) error, error) {
	if err := requireLinux(); err != nil {
		return nil, nil, err
	}
	var a struct {
		Repo       RepoConfig `json:"repo"`
		ReadSubset int        `json:"read_data_percent"` // 0 = structure only
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if err := a.Repo.Validate(); err != nil {
		return nil, nil, err
	}
	if a.ReadSubset < 0 || a.ReadSubset > 100 {
		return nil, nil, errors.New("read_data_percent must be 0-100")
	}
	return nil, func(conn net.Conn) error {
		ctx, cancel := streamCtx(ctx, conn)
		defer cancel()
		fw := &frameWriter{json.NewEncoder(conn)}
		fw.send(BackupFrame{D: "checking repository"})
		args := []string{"check", "--no-lock"}
		if a.ReadSubset > 0 {
			args = append(args, "--read-data-subset="+strconv.Itoa(a.ReadSubset)+"%")
		}
		out, err := runRestic(ctx, &a.Repo, args...)
		if err != nil {
			return fw.send(BackupFrame{Done: true, Error: err.Error()})
		}
		b, _ := json.Marshal(map[string]string{"output": tail(string(out), 1000)})
		return fw.send(BackupFrame{Done: true, P: 1, Result: b})
	}, nil
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

type ForgetArgs struct {
	Repo        RepoConfig `json:"repo"`
	KeepLast    int        `json:"keep_last"`
	KeepDaily   int        `json:"keep_daily"`
	KeepWeekly  int        `json:"keep_weekly"`
	KeepMonthly int        `json:"keep_monthly"`
	KeepYearly  int        `json:"keep_yearly"`
	Prune       bool       `json:"prune"`
}

// backupForget applies retention to this node's own snapshots (host and
// raynodes tag). At least one snapshot is always kept.
func backupForget(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	if err := requireLinux(); err != nil {
		return nil, err
	}
	var a ForgetArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := a.Repo.Validate(); err != nil {
		return nil, err
	}
	keep := map[string]int{"--keep-last": a.KeepLast, "--keep-daily": a.KeepDaily, "--keep-weekly": a.KeepWeekly, "--keep-monthly": a.KeepMonthly, "--keep-yearly": a.KeepYearly}
	total := 0
	args := []string{"forget", "--json", "--tag", "raynodes"}
	host, _ := os.Hostname()
	args = append(args, "--host", host)
	for _, k := range []string{"--keep-last", "--keep-daily", "--keep-weekly", "--keep-monthly", "--keep-yearly"} {
		v := keep[k]
		if v < 0 || v > 10000 {
			return nil, errors.New("invalid retention value")
		}
		if v > 0 {
			args = append(args, k, strconv.Itoa(v))
			total += v
		}
	}
	if total == 0 {
		return nil, errors.New("refusing a retention policy that keeps nothing")
	}
	if a.Prune {
		args = append(args, "--prune")
	}
	runRestic(ctx, &a.Repo, "unlock")
	out, err := runRestic(ctx, &a.Repo, args...)
	if err != nil {
		return nil, err
	}
	removed := 0
	// --json output: one array per group; with --prune, prune text follows.
	if i := bytes.IndexByte(out, '\n'); i > 0 || len(out) > 0 {
		first := out
		if i > 0 {
			first = out[:i]
		}
		var groups []struct {
			Remove []json.RawMessage `json:"remove"`
		}
		if json.Unmarshal(first, &groups) == nil {
			for _, g := range groups {
				removed += len(g.Remove)
			}
		}
	}
	return map[string]int{"removed": removed}, nil
}
