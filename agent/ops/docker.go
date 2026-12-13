package ops

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Docker access goes only through the local socket, inside the helper. The
// socket is never exposed on the network. Socket access is root-equivalent,
// which is why the docker capability is opt-in per node.

var idRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,255}$`)
var projectRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func init() {
	rpcs["docker.ps"] = dockerPS
	rpcs["docker.inspect"] = dockerInspect
	rpcs["docker.stats"] = dockerStats
	rpcs["docker.action"] = dockerAction
	rpcs["docker.remove"] = dockerRemove
	rpcs["docker.images"] = dockerGet("/images/json")
	rpcs["docker.rmi"] = dockerRmi
	rpcs["docker.volumes"] = dockerGet("/volumes")
	rpcs["docker.networks"] = dockerGet("/networks")
	rpcs["docker.stacks"] = dockerStacks
	streams["docker.logs"] = dockerLogs
	streams["docker.stack"] = dockerStack
}

func (e *Executor) dockerClient() *http.Client {
	sock := e.Policy.DockerSocket
	if sock == "" {
		sock = "/var/run/docker.sock"
	}
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
}

func (e *Executor) docker(ctx context.Context, method, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, "http://docker/v1.41"+path, nil)
	if err != nil {
		return err
	}
	resp, err := e.dockerClient().Do(req)
	if err != nil {
		return fmt.Errorf("docker unavailable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var m struct{ Message string }
		json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&m)
		return fmt.Errorf("docker: %s (%d)", m.Message, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(out)
}

func dockerGet(path string) rpcFn {
	return func(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
		var v any
		return v, e.docker(ctx, "GET", path, &v)
	}
}

type idArg struct {
	ID string `json:"id"`
}

func (a idArg) valid() error {
	if !idRE.MatchString(a.ID) {
		return errors.New("invalid container id")
	}
	return nil
}

type container struct {
	ID      string            `json:"Id"`
	Names   []string          `json:"Names"`
	Image   string            `json:"Image"`
	State   string            `json:"State"`
	Status  string            `json:"Status"`
	Created int64             `json:"Created"`
	Labels  map[string]string `json:"Labels"`
	Ports   []struct {
		IP          string
		PrivatePort int
		PublicPort  int
		Type        string
	} `json:"Ports"`
}

func (e *Executor) containers(ctx context.Context) ([]container, error) {
	var cs []container
	return cs, e.docker(ctx, "GET", "/containers/json?all=1", &cs)
}

func dockerPS(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	cs, err := e.containers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(cs))
	for _, c := range cs {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		ports := []string{}
		for _, p := range c.Ports {
			if p.PublicPort > 0 {
				ports = append(ports, fmt.Sprintf("%s:%d->%d/%s", p.IP, p.PublicPort, p.PrivatePort, p.Type))
			}
		}
		health := ""
		if i := strings.Index(c.Status, "("); i >= 0 {
			health = strings.Trim(c.Status[i:], "()")
		}
		out = append(out, map[string]any{"id": c.ID[:12], "full_id": c.ID, "name": name, "image": c.Image, "state": c.State, "status": c.Status,
			"health": health, "created": c.Created, "ports": ports, "project": c.Labels["com.docker.compose.project"], "service": c.Labels["com.docker.compose.service"]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["name"].(string) < out[j]["name"].(string) })
	return out, nil
}

func dockerInspect(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a idArg
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := a.valid(); err != nil {
		return nil, err
	}
	var v map[string]any
	if err := e.docker(ctx, "GET", "/containers/"+url.PathEscape(a.ID)+"/json", &v); err != nil {
		return nil, err
	}
	// Environment variables often hold credentials: return names only.
	if cfg, ok := v["Config"].(map[string]any); ok {
		if env, ok := cfg["Env"].([]any); ok {
			for i, kv := range env {
				if s, ok := kv.(string); ok {
					if k, _, found := strings.Cut(s, "="); found {
						env[i] = k + "=<redacted>"
					}
				}
			}
		}
	}
	return v, nil
}

func dockerStats(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	cs, err := e.containers(ctx)
	if err != nil {
		return nil, err
	}
	type st struct {
		CPU      float64 `json:"cpu"`
		MemUsage uint64  `json:"mem_usage"`
		MemLimit uint64  `json:"mem_limit"`
	}
	out := map[string]st{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, c := range cs {
		if c.State != "running" {
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var s struct {
				CPUStats struct {
					CPUUsage struct {
						TotalUsage uint64 `json:"total_usage"`
					} `json:"cpu_usage"`
					SystemUsage uint64 `json:"system_cpu_usage"`
					OnlineCPUs  uint64 `json:"online_cpus"`
				} `json:"cpu_stats"`
				PreCPUStats struct {
					CPUUsage struct {
						TotalUsage uint64 `json:"total_usage"`
					} `json:"cpu_usage"`
					SystemUsage uint64 `json:"system_cpu_usage"`
				} `json:"precpu_stats"`
				MemoryStats struct {
					Usage uint64            `json:"usage"`
					Limit uint64            `json:"limit"`
					Stats map[string]uint64 `json:"stats"`
				} `json:"memory_stats"`
			}
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if e.docker(cctx, "GET", "/containers/"+id+"/stats?stream=false", &s) != nil {
				return
			}
			cpu := 0.0
			dc := float64(s.CPUStats.CPUUsage.TotalUsage) - float64(s.PreCPUStats.CPUUsage.TotalUsage)
			ds := float64(s.CPUStats.SystemUsage) - float64(s.PreCPUStats.SystemUsage)
			if dc > 0 && ds > 0 {
				n := float64(s.CPUStats.OnlineCPUs)
				if n == 0 {
					n = 1
				}
				cpu = dc / ds * n * 100
			}
			mem := s.MemoryStats.Usage
			if c := s.MemoryStats.Stats["inactive_file"]; c < mem {
				mem -= c
			}
			mu.Lock()
			out[id[:12]] = st{CPU: cpu, MemUsage: mem, MemLimit: s.MemoryStats.Limit}
			mu.Unlock()
		}(c.ID)
	}
	wg.Wait()
	return out, nil
}

func dockerAction(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := (idArg{a.ID}).valid(); err != nil {
		return nil, err
	}
	switch a.Action {
	case "start", "stop", "restart", "pause", "unpause":
	default:
		return nil, errors.New("invalid action")
	}
	return map[string]bool{"ok": true}, e.docker(ctx, "POST", "/containers/"+url.PathEscape(a.ID)+"/"+a.Action, nil)
}

func dockerRemove(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a struct {
		ID    string `json:"id"`
		Force bool   `json:"force"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := (idArg{a.ID}).valid(); err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, e.docker(ctx, "DELETE", fmt.Sprintf("/containers/%s?force=%t", url.PathEscape(a.ID), a.Force), nil)
}

func dockerRmi(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a idArg
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := a.valid(); err != nil {
		return nil, err
	}
	var v any
	return v, e.docker(ctx, "DELETE", "/images/"+url.PathEscape(a.ID), &v)
}

type stack struct {
	Name       string   `json:"name"`
	WorkingDir string   `json:"working_dir"`
	Files      []string `json:"files"`
	Running    int      `json:"running"`
	Total      int      `json:"total"`
	Services   []string `json:"services"`
}

func (e *Executor) stacks(ctx context.Context) (map[string]*stack, error) {
	cs, err := e.containers(ctx)
	if err != nil {
		return nil, err
	}
	m := map[string]*stack{}
	for _, c := range cs {
		p := c.Labels["com.docker.compose.project"]
		if p == "" {
			continue
		}
		s := m[p]
		if s == nil {
			s = &stack{Name: p, WorkingDir: c.Labels["com.docker.compose.project.working_dir"]}
			if f := c.Labels["com.docker.compose.project.config_files"]; f != "" {
				s.Files = strings.Split(f, ",")
			}
			m[p] = s
		}
		s.Total++
		if c.State == "running" {
			s.Running++
		}
		s.Services = append(s.Services, c.Labels["com.docker.compose.service"])
	}
	return m, nil
}

func dockerStacks(ctx context.Context, e *Executor, _ json.RawMessage) (any, error) {
	m, err := e.stacks(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*stack, 0, len(m))
	for _, s := range m {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// docker.stack runs docker compose for an existing project. Working dir and
// compose files come from the containers' own labels, never from the caller.
func dockerStack(ctx context.Context, e *Executor, raw json.RawMessage) (any, func(net.Conn) error, error) {
	var a struct{ Project, Action string }
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if !projectRE.MatchString(a.Project) {
		return nil, nil, errors.New("invalid project")
	}
	var verb []string
	switch a.Action {
	case "up":
		verb = []string{"up", "-d", "--remove-orphans"}
	case "down":
		verb = []string{"down"}
	case "restart":
		verb = []string{"restart"}
	case "pull":
		verb = []string{"pull"}
	default:
		return nil, nil, errors.New("invalid action")
	}
	m, err := e.stacks(ctx)
	if err != nil {
		return nil, nil, err
	}
	s := m[a.Project]
	if s == nil || s.WorkingDir == "" {
		return nil, nil, errors.New("unknown compose project")
	}
	argv := []string{"compose", "-p", s.Name, "--project-directory", s.WorkingDir}
	for _, f := range s.Files {
		argv = append(argv, "-f", f)
	}
	argv = append(argv, verb...)
	return nil, func(conn net.Conn) error {
		cmd := exec.CommandContext(ctx, "docker", argv...)
		cmd.Dir = s.WorkingDir
		cmd.Env = baseEnv()
		cmd.Stdout, cmd.Stderr = conn, conn
		err := cmd.Run()
		fmt.Fprintf(conn, "\n[exit: %v]\n", errOrZero(err))
		return err
	}, nil
}

func errOrZero(err error) any {
	if err == nil {
		return 0
	}
	return err
}

func dockerLogs(ctx context.Context, e *Executor, raw json.RawMessage) (any, func(net.Conn) error, error) {
	var a struct {
		ID   string `json:"id"`
		Tail int    `json:"tail"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, nil, err
	}
	if err := (idArg{a.ID}).valid(); err != nil {
		return nil, nil, err
	}
	if a.Tail <= 0 || a.Tail > 5000 {
		a.Tail = 300
	}
	var ins struct{ Config struct{ Tty bool } }
	if err := e.docker(ctx, "GET", "/containers/"+url.PathEscape(a.ID)+"/json", &ins); err != nil {
		return nil, nil, err
	}
	return nil, func(conn net.Conn) error {
		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		cancelOnClose(conn, cancel)
		req, _ := http.NewRequestWithContext(cctx, "GET", fmt.Sprintf("http://docker/v1.41/containers/%s/logs?stdout=1&stderr=1&follow=1&timestamps=1&tail=%d", url.PathEscape(a.ID), a.Tail), nil)
		resp, err := e.dockerClient().Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if ins.Config.Tty {
			_, err = io.Copy(conn, resp.Body)
			return err
		}
		return demux(conn, bufio.NewReader(resp.Body))
	}, nil
}

// demux strips Docker's 8-byte multiplexed stream headers.
func demux(w io.Writer, r io.Reader) error {
	var h [8]byte
	for {
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(h[4:])
		if _, err := io.CopyN(w, r, int64(n)); err != nil {
			return err
		}
	}
}
