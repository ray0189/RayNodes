package ops

// Antivirus with ClamAV (clamscan), run by the root helper when node policy
// sets allow_antivirus.
//
// Scans run at the lowest CPU and I/O priority, stay on one filesystem,
// never follow symbolic links, skip pseudo-filesystems and the quarantine,
// and cap per-file and per-scan sizes.
//
// Quarantine moves a file into /var/lib/raynodes/quarantine (root only,
// mode 0000) after ClamAV detects it again at that moment, so the
// controller can't use it to remove arbitrary files. Metadata (original
// path, mode, owner, SHA-256, signature) stays on the device; release writes
// back only to the recorded original path, never to one the controller
// supplies, and refuses if something exists there.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

func init() {
	rpcs["av.status"] = avStatus
	streams["av.scan"] = avScan
	rpcs["av.quarantine"] = avQuarantine
	rpcs["av.list"] = avList
	rpcs["av.release"] = avRelease
	rpcs["av.delete"] = avDelete
}

var (
	QuarantineDir = "/var/lib/raynodes/quarantine"
	clamscanCmd   = "clamscan"
	ClamDB        = "" // tests: a signature database to use instead of the default
	sigRE         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,199}$`)
	qidRE         = regexp.MustCompile(`^[0-9a-f]{24}$`)
)

const maxDetections = 5000

type AVDetection struct {
	Path      string `json:"path"`
	Signature string `json:"signature"`
}

type AVScanResult struct {
	Detections []AVDetection `json:"detections"`
	Truncated  bool          `json:"truncated,omitempty"`
	Errors     int           `json:"errors"`
	Seconds    int           `json:"seconds"`
	Engine     string        `json:"engine"`
}

func avStatus(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	if err := requireLinux(); err != nil {
		return nil, err
	}
	out, _, err := runCmd(ctx, clamscanCmd, "--version")
	if err != nil {
		return map[string]any{"installed": false}, nil
	}
	return map[string]any{"installed": true, "version": clip200(strings.TrimSpace(out))}, nil
}

func clip200(s string) string {
	if len(s) > 200 {
		return s[:200]
	}
	return s
}

type AVScanArgs struct {
	Paths      []string `json:"paths"`
	MaxFileMiB int      `json:"max_file_mib"`
}

func (a *AVScanArgs) Validate() error {
	if len(a.Paths) == 0 || len(a.Paths) > 20 {
		return errors.New("1-20 paths required")
	}
	for _, p := range a.Paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\x00\n") {
			return fmt.Errorf("invalid path %q", p)
		}
	}
	if a.MaxFileMiB < 0 || a.MaxFileMiB > 4000 {
		return errors.New("max file size must be 0-4000 MiB")
	}
	return nil
}

func clamArgs(maxFileMiB int) []string {
	if maxFileMiB == 0 {
		maxFileMiB = 100
	}
	args := []string{"--infected", "--no-summary", "--stdout", "--recursive",
		"--cross-fs=no", "--follow-dir-symlinks=0", "--follow-file-symlinks=0",
		fmt.Sprintf("--max-filesize=%dM", maxFileMiB), fmt.Sprintf("--max-scansize=%dM", maxFileMiB*4)}
	if ClamDB != "" {
		args = append(args, "--database="+ClamDB)
	}
	for _, d := range []string{"/proc", "/sys", "/dev", "/run", QuarantineDir} {
		args = append(args, "--exclude-dir=^"+regexp.QuoteMeta(d)+"(/|$)")
	}
	return args
}

// lowPriority wraps a command in nice and ionice when available.
func lowPriority(ctx context.Context, name string, args ...string) *exec.Cmd {
	if p, err := exec.LookPath("ionice"); err == nil {
		args = append([]string{"-c3", name}, args...)
		name = p
	}
	if p, err := exec.LookPath("nice"); err == nil {
		args = append([]string{"-n", "19", name}, args...)
		name = p
	}
	return exec.CommandContext(ctx, name, args...)
}

// parseClamLine parses "<path>: <signature> FOUND".
func parseClamLine(l string) (AVDetection, bool) {
	if !strings.HasSuffix(l, " FOUND") {
		return AVDetection{}, false
	}
	l = strings.TrimSuffix(l, " FOUND")
	i := strings.LastIndex(l, ": ")
	if i <= 0 {
		return AVDetection{}, false
	}
	d := AVDetection{Path: l[:i], Signature: l[i+2:]}
	if !filepath.IsAbs(d.Path) || !sigRE.MatchString(d.Signature) {
		return AVDetection{}, false
	}
	return d, true
}

func runClam(ctx context.Context, a *AVScanArgs, progress func(string)) (*AVScanResult, error) {
	if _, err := exec.LookPath(clamscanCmd); err != nil {
		return nil, errors.New("ClamAV is not installed on this device (install clamav and run freshclam)")
	}
	start := time.Now()
	args := append(clamArgs(a.MaxFileMiB), "--")
	args = append(args, a.Paths...)
	cmd := lowPriority(ctx, clamscanCmd, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	var errb bytes.Buffer
	cmd.Stderr = &limitedBuf{b: &errb, n: 64 << 10}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	res := &AVScanResult{Detections: []AVDetection{}}
	stop := make(chan struct{})
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				progress(fmt.Sprintf("scanning for %s", time.Since(start).Round(time.Second)))
			}
		}
	}()
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if d, ok := parseClamLine(sc.Text()); ok {
			if len(res.Detections) >= maxDetections {
				res.Truncated = true
				continue
			}
			res.Detections = append(res.Detections, d)
			progress(fmt.Sprintf("%d detected so far", len(res.Detections)))
		}
	}
	err = cmd.Wait()
	close(stop)
	res.Seconds = int(time.Since(start).Seconds())
	res.Errors = strings.Count(errb.String(), "ERROR") + strings.Count(errb.String(), "WARNING")
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	switch code {
	case 0, 1:
	case 2: // some files could not be scanned; detections are still valid
		if len(res.Detections) == 0 && res.Errors == 0 {
			return nil, fmt.Errorf("clamscan failed: %s", clip200(strings.TrimSpace(errb.String())))
		}
	default:
		return nil, fmt.Errorf("clamscan failed (%v): %s", err, clip200(strings.TrimSpace(errb.String())))
	}
	if v, _, err := runCmd(ctx, clamscanCmd, "--version"); err == nil {
		res.Engine = clip200(strings.TrimSpace(v))
	}
	return res, nil
}

func avScan(ctx context.Context, e *Executor, raw json.RawMessage) (any, func(net.Conn) error, error) {
	if err := requireLinux(); err != nil {
		return nil, nil, err
	}
	var a AVScanArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if err := a.Validate(); err != nil {
		return nil, nil, err
	}
	return nil, func(conn net.Conn) error {
		ctx, cancel := streamCtx(ctx, conn)
		defer cancel()
		fw := &frameWriter{json.NewEncoder(conn)}
		res, err := runClam(ctx, &a, func(d string) { fw.send(BackupFrame{D: d}) })
		if err != nil {
			return fw.send(BackupFrame{Done: true, Error: err.Error()})
		}
		b, _ := json.Marshal(res)
		return fw.send(BackupFrame{Done: true, Result: b})
	}, nil
}

type QuarantineItem struct {
	ID        string    `json:"id"`
	Path      string    `json:"path"`
	Signature string    `json:"signature"`
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	Mode      uint32    `json:"mode"`
	UID       int       `json:"uid"`
	GID       int       `json:"gid"`
	At        time.Time `json:"at"`
}

func ensureQuarantineDir() error {
	if err := os.MkdirAll(QuarantineDir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(QuarantineDir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
		return errors.New("quarantine directory is missing or accessible to others")
	}
	return nil
}

// avQuarantine: args {path}. The file must be detected again now.
func avQuarantine(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	if err := requireLinux(); err != nil {
		return nil, err
	}
	var a struct{ Path string }
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	p := filepath.Clean(a.Path)
	if !filepath.IsAbs(p) || p != a.Path || strings.HasPrefix(p, QuarantineDir+"/") {
		return nil, errors.New("invalid path")
	}
	if err := ensureQuarantineDir(); err != nil {
		return nil, err
	}
	dir, base := filepath.Dir(p), filepath.Base(p)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// Move the file aside within its directory under an unpredictable name
	// (atomic, never follows a symbolic link), then work on that name.
	b := make([]byte, 12)
	rand.Read(b)
	id := hex.EncodeToString(b)
	hidden := ".raynodes-q-" + id
	fi, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	// Confirm the detection on exactly this file before touching it.
	sig, err := confirmDetection(ctx, p)
	if err != nil {
		return nil, err
	}
	if err := root.Rename(base, hidden); err != nil {
		return nil, err
	}
	restore := func() { root.Rename(hidden, base) }
	f, err := root.OpenFile(hidden, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		restore()
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(st, fi) {
		restore()
		return nil, errors.New("the file changed while it was being quarantined")
	}
	item := QuarantineItem{ID: id, Path: p, Signature: sig, Size: st.Size(), Mode: uint32(st.Mode().Perm()), At: time.Now().UTC()}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		item.UID, item.GID = int(s.Uid), int(s.Gid)
	}
	dst := filepath.Join(QuarantineDir, id+".bin")
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o000)
	if err != nil {
		restore()
		return nil, err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), f)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(dst)
		restore()
		return nil, err
	}
	item.SHA256 = hex.EncodeToString(h.Sum(nil))
	meta, _ := json.Marshal(item)
	if err := os.WriteFile(filepath.Join(QuarantineDir, id+".json"), meta, 0o600); err != nil {
		os.Remove(dst)
		restore()
		return nil, err
	}
	if err := root.Remove(hidden); err != nil {
		return nil, fmt.Errorf("copied to quarantine but could not remove the original: %w", err)
	}
	return item, nil
}

func confirmDetection(ctx context.Context, p string) (string, error) {
	if _, err := exec.LookPath(clamscanCmd); err != nil {
		return "", errors.New("ClamAV is not installed on this device")
	}
	args := []string{"--infected", "--no-summary", "--stdout", "--follow-file-symlinks=0", "--max-filesize=4000M", "--max-scansize=4000M"}
	if ClamDB != "" {
		args = append(args, "--database="+ClamDB)
	}
	cmd := lowPriority(ctx, clamscanCmd, append(args, "--", p)...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	out, _ := cmd.Output()
	for _, l := range strings.Split(string(out), "\n") {
		if d, ok := parseClamLine(l); ok && d.Path == p {
			return d.Signature, nil
		}
	}
	return "", errors.New("ClamAV does not detect this file now; nothing was quarantined")
}

func readItem(id string) (*QuarantineItem, error) {
	if !qidRE.MatchString(id) {
		return nil, errors.New("invalid quarantine id")
	}
	b, err := os.ReadFile(filepath.Join(QuarantineDir, id+".json"))
	if err != nil {
		return nil, errors.New("no such quarantined file")
	}
	var it QuarantineItem
	if json.Unmarshal(b, &it) != nil || it.ID != id {
		return nil, errors.New("damaged quarantine record")
	}
	return &it, nil
}

func avList(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	out := []QuarantineItem{}
	ents, err := os.ReadDir(QuarantineDir)
	if err != nil {
		return out, nil
	}
	for _, en := range ents {
		if id, ok := strings.CutSuffix(en.Name(), ".json"); ok {
			if it, err := readItem(id); err == nil {
				out = append(out, *it)
			}
		}
	}
	return out, nil
}

func avDelete(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a struct{ ID string }
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	it, err := readItem(a.ID)
	if err != nil {
		return nil, err
	}
	if err := os.Remove(filepath.Join(QuarantineDir, it.ID+".bin")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return it, os.Remove(filepath.Join(QuarantineDir, it.ID+".json"))
}

// avRelease restores a quarantined file to its recorded original path.
func avRelease(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a struct{ ID string }
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	it, err := readItem(a.ID)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Dir(it.Path))
	if err != nil {
		return nil, fmt.Errorf("the original directory is gone: %w", err)
	}
	defer root.Close()
	base := filepath.Base(it.Path)
	if _, err := root.Lstat(base); err == nil {
		return nil, errors.New("something now exists at the original path; nothing was restored")
	}
	src, err := os.Open(filepath.Join(QuarantineDir, it.ID+".bin"))
	if err != nil {
		return nil, err
	}
	defer src.Close()
	dst, err := root.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(dst, h), src)
	if err == nil && hex.EncodeToString(h.Sum(nil)) != it.SHA256 {
		err = errors.New("the quarantined copy is damaged (checksum mismatch)")
	}
	if err == nil {
		err = dst.Chown(it.UID, it.GID)
	}
	if err == nil {
		err = dst.Chmod(os.FileMode(it.Mode) & 0o777)
	}
	if err == nil {
		err = dst.Sync()
	}
	dst.Close()
	if err != nil {
		root.Remove(base)
		return nil, err
	}
	os.Remove(filepath.Join(QuarantineDir, it.ID+".bin"))
	os.Remove(filepath.Join(QuarantineDir, it.ID+".json"))
	return it, nil
}
