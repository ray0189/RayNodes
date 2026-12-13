// Package cloudflare is a minimal client for the Cloudflare API calls RayNodes
// needs to publish its two hostnames through a Cloudflare Tunnel.
//
// Safety rules (enforced here and tested): RayNodes only ADDS ingress rules
// and DNS records for its own hostnames, never edits or deletes anything it
// did not create, preserves every existing rule and field, and refuses when a
// hostname is already in use.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const DefaultBase = "https://api.cloudflare.com/client/v4"

type Client struct {
	Token string
	Base  string // DefaultBase in production; overridden only by tests
	HTTP  *http.Client
}

func New(token string) *Client {
	return &Client{Token: token, Base: DefaultBase, HTTP: &http.Client{Timeout: 20 * time.Second}}
}

type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare unreachable: %w", err)
	}
	defer resp.Body.Close()
	var env struct {
		Success bool            `json:"success"`
		Errors  []apiError      `json:"errors"`
		Result  json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&env); err != nil {
		return fmt.Errorf("cloudflare: unexpected response (%d)", resp.StatusCode)
	}
	if !env.Success {
		msgs := []string{}
		for _, e := range env.Errors {
			msgs = append(msgs, fmt.Sprintf("%s (%d)", e.Message, e.Code))
		}
		if len(msgs) == 0 {
			msgs = append(msgs, fmt.Sprintf("HTTP %d", resp.StatusCode))
		}
		return errors.New("cloudflare: " + strings.Join(msgs, "; "))
	}
	if out != nil {
		return json.Unmarshal(env.Result, out)
	}
	return nil
}

func (c *Client) Verify(ctx context.Context) error {
	var r struct{ Status string }
	if err := c.do(ctx, "GET", "/user/tokens/verify", nil, &r); err != nil {
		return err
	}
	if r.Status != "active" {
		return fmt.Errorf("cloudflare: token is %s", r.Status)
	}
	return nil
}

type Account struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (c *Client) Accounts(ctx context.Context) ([]Account, error) {
	var r []Account
	return r, c.do(ctx, "GET", "/accounts?per_page=50", nil, &r)
}

type Tunnel struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Status       string `json:"status"`
	RemoteConfig bool   `json:"remote_config"`
	Connections  []struct {
		ColoName string `json:"colo_name"`
	} `json:"connections"`
}

func (c *Client) Tunnels(ctx context.Context, acct string) ([]Tunnel, error) {
	var r []Tunnel
	return r, c.do(ctx, "GET", "/accounts/"+url.PathEscape(acct)+"/cfd_tunnel?is_deleted=false&per_page=100", nil, &r)
}

func (c *Client) CreateTunnel(ctx context.Context, acct, name string) (*Tunnel, error) {
	var t Tunnel
	err := c.do(ctx, "POST", "/accounts/"+url.PathEscape(acct)+"/cfd_tunnel", map[string]string{"name": name, "config_src": "cloudflare"}, &t)
	return &t, err
}

func (c *Client) TunnelToken(ctx context.Context, acct, id string) (string, error) {
	var tok string
	err := c.do(ctx, "GET", "/accounts/"+url.PathEscape(acct)+"/cfd_tunnel/"+url.PathEscape(id)+"/token", nil, &tok)
	return tok, err
}

// TunnelConfig returns the remotely-managed config object (may be null).
func (c *Client) TunnelConfig(ctx context.Context, acct, id string) (json.RawMessage, error) {
	var r struct {
		Config json.RawMessage `json:"config"`
	}
	err := c.do(ctx, "GET", "/accounts/"+url.PathEscape(acct)+"/cfd_tunnel/"+url.PathEscape(id)+"/configurations", nil, &r)
	return r.Config, err
}

func (c *Client) PutTunnelConfig(ctx context.Context, acct, id string, cfg json.RawMessage) error {
	return c.do(ctx, "PUT", "/accounts/"+url.PathEscape(acct)+"/cfd_tunnel/"+url.PathEscape(id)+"/configurations",
		map[string]json.RawMessage{"config": cfg}, nil)
}

type Zone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ZoneFor finds the zone that contains host (longest matching suffix).
func (c *Client) ZoneFor(ctx context.Context, host string) (*Zone, error) {
	parts := strings.Split(host, ".")
	for i := 0; i < len(parts)-1; i++ {
		name := strings.Join(parts[i:], ".")
		var zs []Zone
		if err := c.do(ctx, "GET", "/zones?name="+url.QueryEscape(name), nil, &zs); err != nil {
			return nil, err
		}
		if len(zs) == 1 {
			return &zs[0], nil
		}
	}
	return nil, fmt.Errorf("no Cloudflare zone in this account contains %s", host)
}

type Record struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
}

func (c *Client) Records(ctx context.Context, zone, name string) ([]Record, error) {
	var r []Record
	return r, c.do(ctx, "GET", "/zones/"+url.PathEscape(zone)+"/dns_records?name="+url.QueryEscape(name), nil, &r)
}

func (c *Client) CreateTunnelCNAME(ctx context.Context, zone, name, tunnelID string) (string, error) {
	var r Record
	err := c.do(ctx, "POST", "/zones/"+url.PathEscape(zone)+"/dns_records", map[string]any{
		"type": "CNAME", "name": name, "content": TunnelTarget(tunnelID), "proxied": true, "ttl": 1,
		"comment": "Managed by RayNodes",
	}, &r)
	return r.ID, err
}

func (c *Client) DeleteRecord(ctx context.Context, zone, id string) error {
	return c.do(ctx, "DELETE", "/zones/"+url.PathEscape(zone)+"/dns_records/"+url.PathEscape(id), nil, nil)
}

func TunnelTarget(tunnelID string) string { return tunnelID + ".cfargotunnel.com" }
