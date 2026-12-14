// Package catalog holds the app templates. They are compiled into the
// controller binary, so the signed release covers them: there is no
// separately downloaded index to tamper with. Each template is a Compose
// file whose only variable parts come from a .env file of validated,
// typed parameters; user input is never inserted into the Compose text.
package catalog

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

//go:embed apps
var files embed.FS

type Param struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	Type    string `json:"type"` // port | bind | name | password
	Default string `json:"default,omitempty"`
	Help    string `json:"help,omitempty"`
}

type App struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Version     string  `json:"version"`
	Category    string  `json:"category"`
	Description string  `json:"description"`
	Website     string  `json:"website"`
	Params      []Param `json:"params"`
	Compose     string  `json:"compose"`
}

var (
	keyRE  = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	nameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,62}$`)
	varRE  = regexp.MustCompile(`\$\{([A-Za-z0-9_]+)\}`)
)

// Load reads and checks every template.
func Load() ([]App, error) {
	dirs, err := fs.ReadDir(files, "apps")
	if err != nil {
		return nil, err
	}
	var out []App
	for _, d := range dirs {
		b, err := files.ReadFile(path.Join("apps", d.Name(), "app.json"))
		if err != nil {
			return nil, err
		}
		var a App
		if err := json.Unmarshal(b, &a); err != nil {
			return nil, fmt.Errorf("%s: %w", d.Name(), err)
		}
		c, err := files.ReadFile(path.Join("apps", d.Name(), "compose.yaml"))
		if err != nil {
			return nil, err
		}
		a.Compose = string(c)
		if err := a.check(); err != nil {
			return nil, fmt.Errorf("%s: %w", d.Name(), err)
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (a *App) check() error {
	declared := map[string]bool{}
	for _, p := range a.Params {
		if !keyRE.MatchString(p.Key) {
			return fmt.Errorf("bad parameter key %q", p.Key)
		}
		switch p.Type {
		case "port", "bind", "name", "password":
		default:
			return fmt.Errorf("bad parameter type %q", p.Type)
		}
		declared[p.Key] = true
	}
	for _, m := range varRE.FindAllStringSubmatch(a.Compose, -1) {
		if !declared[m[1]] {
			return fmt.Errorf("compose uses undeclared ${%s}", m[1])
		}
	}
	return nil
}

func Get(id string) (*App, error) {
	apps, err := Load()
	if err != nil {
		return nil, err
	}
	for i := range apps {
		if apps[i].ID == id {
			return &apps[i], nil
		}
	}
	return nil, errors.New("no such app")
}

// Env validates the values by type, fills defaults and generates empty
// passwords, and returns the .env text and the values used (passwords
// included, for showing once).
func (a *App) Env(values map[string]string) (string, map[string]string, error) {
	used := map[string]string{}
	var b strings.Builder
	ports := map[string]bool{}
	for _, p := range a.Params {
		v := strings.TrimSpace(values[p.Key])
		if v == "" {
			v = p.Default
		}
		switch p.Type {
		case "port":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 65535 {
				return "", nil, fmt.Errorf("%s: a port number 1-65535 is required", p.Label)
			}
			if ports[v] {
				return "", nil, fmt.Errorf("%s: port %s is used twice", p.Label, v)
			}
			ports[v] = true
			v = strconv.Itoa(n)
		case "bind":
			ip := net.ParseIP(v)
			if ip == nil || ip.To4() == nil {
				return "", nil, fmt.Errorf("%s: an IPv4 address is required (127.0.0.1 or 0.0.0.0)", p.Label)
			}
			v = ip.String()
		case "name":
			if !nameRE.MatchString(v) {
				return "", nil, fmt.Errorf("%s: letters, digits and _ only, starting with a letter", p.Label)
			}
		case "password":
			if v == "" {
				r := make([]byte, 24)
				rand.Read(r)
				v = hex.EncodeToString(r)
			}
			if len(v) < 16 || len(v) > 128 || strings.ContainsAny(v, "\"'`$\\\n\r #=") {
				return "", nil, fmt.Errorf("%s: 16-128 characters without quotes, spaces, $, #, = or backslashes", p.Label)
			}
		}
		used[p.Key] = v
		fmt.Fprintf(&b, "%s=%s\n", p.Key, v)
	}
	return b.String(), used, nil
}
