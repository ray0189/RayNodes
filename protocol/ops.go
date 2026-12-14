package protocol

import "encoding/json"

// Capability groups. Controller-side user permissions and node-side policy
// are both expressed in these terms and are enforced independently.
const (
	CapMonitor  = "monitor"
	CapTerminal = "terminal"
	CapDocker   = "docker"
	CapFiles    = "files"
	CapPackages = "packages"
	CapNetwork  = "network"
	CapAdmin    = "admin"
	// CapLogs covers continuous log collection. It is granted only by the
	// node policy (collect_logs) and is never invoked by the controller.
	CapLogs = "logs"
	// CapProbe allows synthetic checks from the node, only to destinations
	// inside the node policy's probe_allow ranges.
	CapProbe = "probe"
	// CapBackup allows backups (read as root) and restores into the node
	// policy's restore_roots. Granted only by the node policy.
	CapBackup = "backup"
	// CapAntivirus allows ClamAV scans (read as root) and quarantine of
	// files ClamAV detects.
	CapAntivirus = "antivirus"
)

var AllCaps = []string{CapMonitor, CapTerminal, CapDocker, CapFiles, CapPackages, CapNetwork, CapAdmin, CapLogs, CapProbe, CapBackup, CapAntivirus}

const StreamOp = "op"

type OpSpec struct {
	Cap       string
	Dangerous bool // requires administrator re-authentication
	Stream    bool // raw byte stream follows the OK response
	// Internal ops are used by the agent itself against its helper; the
	// controller can never request them.
	Internal bool
}

// Ops is the complete list of operations a node can perform. Anything not
// listed here is refused by the controller, the agent and the helper.
var Ops = map[string]OpSpec{
	"sys.info":             {Cap: CapMonitor},
	"disk.info":            {Cap: CapMonitor},
	"disk.smart":           {Cap: CapMonitor},
	"storage.status":       {Cap: CapMonitor},
	"wg.status":            {Cap: CapMonitor},
	"vm.list":              {Cap: CapMonitor},
	"net.info":             {Cap: CapMonitor},
	"proc.list":            {Cap: CapMonitor},
	"pkg.updates":          {Cap: CapMonitor},
	"pkg.inventory":        {Cap: CapMonitor},
	"pkg.status":           {Cap: CapMonitor},
	"proc.kill":            {Cap: CapAdmin, Dangerous: true},
	"svc.list":             {Cap: CapAdmin},
	"svc.action":           {Cap: CapAdmin},
	"svc.detail":           {Cap: CapAdmin},
	"svc.history":          {Cap: CapAdmin},
	"logs.journal":         {Cap: CapAdmin},
	"logs.follow":          {Cap: CapAdmin, Stream: true},
	"power.reboot":         {Cap: CapAdmin, Dangerous: true},
	"power.shutdown":       {Cap: CapAdmin, Dangerous: true},
	"agent.update":         {Cap: CapAdmin, Dangerous: true},
	"exec.run":             {Cap: CapTerminal, Dangerous: true},
	"terminal":             {Cap: CapTerminal, Stream: true},
	"pkg.refresh":          {Cap: CapPackages},
	"pkg.upgrade":          {Cap: CapPackages, Dangerous: true, Stream: true},
	"files.list":           {Cap: CapFiles},
	"files.read":           {Cap: CapFiles},
	"files.write":          {Cap: CapFiles},
	"files.mkdir":          {Cap: CapFiles},
	"files.rename":         {Cap: CapFiles},
	"files.delete":         {Cap: CapFiles, Dangerous: true},
	"files.download":       {Cap: CapFiles, Stream: true},
	"files.upload":         {Cap: CapFiles, Stream: true},
	"files.hash":           {Cap: CapFiles},
	"files.find":           {Cap: CapFiles},
	"files.read_range":     {Cap: CapFiles, Stream: true},
	"files.write_range":    {Cap: CapFiles, Stream: true},
	"files.part":           {Cap: CapFiles},
	"files.commit":         {Cap: CapFiles},
	"files.abort":          {Cap: CapFiles},
	"docker.ps":            {Cap: CapDocker},
	"docker.meta":          {Cap: CapDocker, Internal: true},
	"sys.listeners":        {Cap: CapMonitor},
	"sys.connections":      {Cap: CapMonitor},
	"sec.fim":              {Cap: CapMonitor},
	"backup.run":           {Cap: CapBackup, Stream: true},
	"backup.snapshots":     {Cap: CapBackup},
	"backup.ls":            {Cap: CapBackup},
	"backup.restore":       {Cap: CapBackup, Dangerous: true, Stream: true},
	"backup.check":         {Cap: CapBackup, Stream: true},
	"backup.forget":        {Cap: CapBackup, Dangerous: true},
	"av.status":            {Cap: CapAntivirus},
	"av.scan":              {Cap: CapAntivirus, Stream: true},
	"av.list":              {Cap: CapAntivirus},
	"av.quarantine":        {Cap: CapAntivirus, Dangerous: true},
	"av.release":           {Cap: CapAntivirus, Dangerous: true},
	"av.delete":            {Cap: CapAntivirus, Dangerous: true},
	"sec.logins":           {Cap: CapMonitor},
	"net.probe":            {Cap: CapProbe},
	"net.trace":            {Cap: CapProbe},
	"logs.collect":         {Cap: CapLogs, Stream: true, Internal: true},
	"docker.inspect":       {Cap: CapDocker},
	"docker.stats":         {Cap: CapDocker},
	"docker.action":        {Cap: CapDocker},
	"docker.remove":        {Cap: CapDocker, Dangerous: true},
	"docker.images":        {Cap: CapDocker},
	"docker.rmi":           {Cap: CapDocker, Dangerous: true},
	"docker.volumes":       {Cap: CapDocker},
	"docker.networks":      {Cap: CapDocker},
	"docker.stacks":        {Cap: CapDocker},
	"docker.stack":         {Cap: CapDocker, Stream: true},
	"docker.compose.read":  {Cap: CapDocker},
	"docker.compose.write": {Cap: CapDocker, Dangerous: true},
	"app.deploy":           {Cap: CapDocker, Dangerous: true, Stream: true},
	"docker.logs":          {Cap: CapDocker, Stream: true},
	"fwd.dial":             {Cap: CapNetwork, Stream: true}, // controller-relayed, node-to-node TLS inside
	"fwd.config":           {Cap: CapNetwork},
}

type OpRequest struct {
	Op    string          `json:"op"`
	Actor string          `json:"actor"`
	Args  json.RawMessage `json:"args,omitempty"`
}

type OpResponse struct {
	OK     bool            `json:"ok"`
	Error  string          `json:"error,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

// Terminal stream frames (after OK): 1-byte type, 4-byte length, payload.
const (
	TermData   byte = 0
	TermResize byte = 1
)

type TermResizeMsg struct {
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

// Forwarding: a source node listens on loopback and relays through the
// controller to a destination node, with node-to-node TLS inside.
type ForwardRule struct {
	ID         string `json:"id"`
	ListenPort int    `json:"listen_port"`
	DstNode    string `json:"dst_node"`
}

type FwdDialArgs struct {
	ForwardID string `json:"forward_id"`
	Target    string `json:"target"`
	SrcNode   string `json:"src_node"`
}

type FwdOpen struct {
	ForwardID string `json:"forward_id"`
}

type FwdOpenResp struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	DstNode string `json:"dst_node,omitempty"`
}

const StreamFwd = "fwd"
