package ops

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"time"
)

func init() { rpcs["files.find"] = filesFind }

const (
	maxFindResults = 1000
	maxFindVisited = 200000
	maxFindDepth   = 32
	findTimeLimit  = 20 * time.Second
)

type FindHit struct {
	Path  string    `json:"path"`
	Size  int64     `json:"size"`
	Dir   bool      `json:"dir"`
	MTime time.Time `json:"mtime"`
}

// files.find searches names (case-insensitive glob, or substring) under a
// directory inside the file roots. Symbolic links are listed, never
// followed; results, depth, files visited and time are bounded.
func filesFind(ctx context.Context, e *Executor, raw json.RawMessage) (any, error) {
	var a struct {
		Path    string `json:"path"`
		Pattern string `json:"pattern"`
		MinSize int64  `json:"min_size"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Pattern == "" || len(a.Pattern) > 200 {
		return nil, errors.New("pattern required (max 200 characters)")
	}
	pat := strings.ToLower(a.Pattern)
	if !strings.ContainsAny(pat, "*?[") {
		pat = "*" + pat + "*"
	}
	if _, err := filepath.Match(pat, ""); err != nil {
		return nil, errors.New("invalid pattern")
	}
	root, err := e.resolve(a.Path)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, findTimeLimit)
	defer cancel()
	hits := []FindHit{}
	visited, truncated := 0, false
	base := strings.Count(root, string(filepath.Separator))
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped
		}
		if ctx.Err() != nil || visited >= maxFindVisited || len(hits) >= maxFindResults {
			truncated = true
			return fs.SkipAll
		}
		visited++
		if d.IsDir() && strings.Count(p, string(filepath.Separator))-base >= maxFindDepth {
			return fs.SkipDir
		}
		if p == root {
			return nil
		}
		if ok, _ := filepath.Match(pat, strings.ToLower(d.Name())); ok {
			info, err := d.Info()
			if err == nil && (a.MinSize == 0 || info.Size() >= a.MinSize) {
				hits = append(hits, FindHit{Path: p, Size: info.Size(), Dir: d.IsDir(), MTime: info.ModTime()})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"hits": hits, "truncated": truncated, "visited": visited}, nil
}
