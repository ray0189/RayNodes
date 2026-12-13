package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/raynodes/raynodes/controller/store"
	"github.com/raynodes/raynodes/protocol"
	"github.com/raynodes/raynodes/protocol/frame"
)

// pushForwards sends a node the forwards it is the source of.
func (s *Server) pushForwards(nodeID string) {
	fs, err := s.Store.Forwards(`WHERE src_node=? AND enabled=1`, nodeID)
	if err != nil {
		return
	}
	rules := []protocol.ForwardRule{}
	for _, f := range fs {
		rules = append(rules, protocol.ForwardRule{ID: f.ID, ListenPort: f.ListenPort, DstNode: f.DstNode})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, _, err = s.nodeOp(ctx, nodeID, "controller", "fwd.config", map[string]any{"rules": rules}, 30*time.Second)
	s.fwdMu.Lock()
	if err != nil {
		s.fwdErr[nodeID] = err.Error()
	} else {
		delete(s.fwdErr, nodeID)
	}
	s.fwdMu.Unlock()
}

// relayForward handles a source node's request to open a forward. The
// controller checks authorization, asks the destination to dial, then only
// copies ciphertext of the node-to-node TLS session.
func (s *Server) relayForward(ac *agentConn, st *yamux.Stream) {
	st.SetReadDeadline(time.Now().Add(15 * time.Second))
	var req protocol.FwdOpen
	if err := frame.ReadJSON(st, &req, 4096); err != nil {
		return
	}
	st.SetReadDeadline(time.Time{})
	fail := func(msg string) {
		frame.WriteJSON(st, protocol.FwdOpenResp{Error: msg})
		s.audit("node:"+ac.nodeID, "fwd.connect", req.ForwardID, "failure", msg, "")
	}
	f, err := s.Store.GetForward(req.ForwardID)
	if err != nil || !f.Enabled || f.SrcNode != ac.nodeID {
		fail("forward not authorised")
		return
	}
	if !s.fwdLim.Hit(f.ID) {
		fail("rate limited")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	dst, _, err := s.nodeOp(ctx, f.DstNode, "forward:"+f.Name, "fwd.dial", protocol.FwdDialArgs{ForwardID: f.ID, Target: f.Target, SrcNode: f.SrcNode}, 20*time.Second)
	cancel()
	if err != nil {
		fail(err.Error())
		return
	}
	defer dst.Close()
	if frame.WriteJSON(st, protocol.FwdOpenResp{OK: true, DstNode: f.DstNode}) != nil {
		return
	}
	s.audit("node:"+ac.nodeID, "fwd.connect", f.ID, "success", f.Name+" -> "+f.DstNode+" "+f.Target, "")
	var once sync.Once
	closeBoth := func() { once.Do(func() { st.Close(); dst.Close() }) }
	go func() { io.Copy(dst, st); closeBoth() }()
	io.Copy(st, dst)
	closeBoth()
}

func (s *Server) handleForwards(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	fs, err := s.Store.Forwards("")
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	s.fwdMu.Lock()
	errs := map[string]string{}
	for k, v := range s.fwdErr {
		errs[k] = v
	}
	s.fwdMu.Unlock()
	if fs == nil {
		fs = []*store.Forward{}
	}
	writeJSON(w, 200, map[string]any{"forwards": fs, "node_errors": errs})
}

func (s *Server) handleCreateForward(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		confirm
		Name       string `json:"name"`
		SrcNode    string `json:"src_node"`
		ListenPort int    `json:"listen_port"`
		DstNode    string `json:"dst_node"`
		Target     string `json:"target"`
	}
	if !decode(w, r, &req) {
		return
	}
	host, port, err := net.SplitHostPort(req.Target)
	p, _ := strconv.Atoi(port)
	if err != nil || host == "" || p < 1 || p > 65535 || req.ListenPort < 1024 || req.ListenPort > 65535 || req.SrcNode == req.DstNode || req.Name == "" || len(req.Name) > 64 {
		writeErr(w, 400, "invalid forward (listen port 1024-65535, target host:port, different nodes)")
		return
	}
	for _, n := range []string{req.SrcNode, req.DstNode} {
		if nd, err := s.Store.GetNode(n); err != nil || nd.Status != "active" {
			writeErr(w, 400, "unknown node "+n)
			return
		}
	}
	if !s.reauth(w, rc, req.confirm) {
		return
	}
	f := &store.Forward{ID: "f_" + randomHex(8), Name: req.Name, SrcNode: req.SrcNode, ListenPort: req.ListenPort, DstNode: req.DstNode, Target: req.Target, Enabled: true, CreatedBy: rc.user.Username, CreatedAt: s.now().Unix()}
	if err := s.Store.CreateForward(f); err != nil {
		writeErr(w, 409, "listen port already used on that node")
		return
	}
	s.audit(rc.user.Username, "fwd.create", f.ID, "success", req.Name+": "+req.SrcNode+":"+strconv.Itoa(req.ListenPort)+" -> "+req.DstNode+" "+req.Target, rc.ip)
	go s.pushForwards(req.SrcNode)
	writeJSON(w, 200, f)
}

func (s *Server) handleUpdateForward(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	var req struct {
		Enabled *bool `json:"enabled"`
		Delete  bool  `json:"delete"`
	}
	if !decode(w, r, &req) {
		return
	}
	f, err := s.Store.GetForward(r.PathValue("fid"))
	if err != nil {
		writeErr(w, 404, "not found")
		return
	}
	switch {
	case req.Delete:
		s.Store.DeleteForward(f.ID)
	case req.Enabled != nil:
		s.Store.SetForwardEnabled(f.ID, *req.Enabled)
	}
	s.audit(rc.user.Username, "fwd.update", f.ID, "success", "delete="+strconv.FormatBool(req.Delete)+" enabled="+derefB(req.Enabled), rc.ip)
	go s.pushForwards(f.SrcNode)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

var _ = json.Marshal
