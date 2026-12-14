package ops

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestWGDumpNeverReturnsKeys(t *testing.T) {
	const priv = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	const psk = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE="
	dump := "wg0\t" + priv + "\tHIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\t51820\toff\n" +
		"wg0\txTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\t" + psk + "\t192.95.5.69:41414\t10.192.122.3/32,10.192.124.0/24\t1733900000\t2048\t4096\t25\n" +
		"wg0\tTrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=\t(none)\t(none)\t10.192.122.4/32\t0\t0\t0\toff\n"
	ifs := parseWGDump(dump)
	b, _ := json.Marshal(ifs)
	if strings.Contains(string(b), priv) || strings.Contains(string(b), psk) {
		t.Fatal("key leaked")
	}
	if len(ifs) != 1 || ifs[0].ListenPort != 51820 || len(ifs[0].Peers) != 2 {
		t.Fatalf("%+v", ifs)
	}
	p := ifs[0].Peers
	if !p[0].PresharedKey || p[0].Endpoint != "192.95.5.69:41414" || len(p[0].AllowedIPs) != 2 || p[0].LastHandshake != 1733900000 || p[0].Keepalive != 25 {
		t.Fatalf("%+v", p[0])
	}
	if p[1].PresharedKey || p[1].Endpoint != "" || p[1].LastHandshake != 0 {
		t.Fatalf("%+v", p[1])
	}
}

// Real kernel WireGuard (needs root/CAP_NET_ADMIN and wg; opt-in).
func TestWGStatusReal(t *testing.T) {
	if os.Getenv("RAYNODES_LIVE_WG") != "1" {
		t.Skip("set RAYNODES_LIVE_WG=1 in a disposable container with CAP_NET_ADMIN")
	}
	k := func(a ...string) string {
		out, err := exec.Command(a[0], a[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v %s", a, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	priv := k("wg", "genkey")
	os.WriteFile("/tmp/k", []byte(priv), 0o600)
	k("ip", "link", "add", "wgt0", "type", "wireguard")
	defer exec.Command("ip", "link", "del", "wgt0").Run()
	peerPub := k("sh", "-c", "wg genkey | wg pubkey")
	k("wg", "set", "wgt0", "private-key", "/tmp/k", "listen-port", "51999", "peer", peerPub, "allowed-ips", "10.9.0.2/32", "endpoint", "192.0.2.1:51820", "persistent-keepalive", "25")
	v, err := wgStatus(context.Background(), &Executor{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(v)
	t.Logf("%s", b)
	if strings.Contains(string(b), priv) || !strings.Contains(string(b), peerPub) || !strings.Contains(string(b), `"listen_port":51999`) || !strings.Contains(string(b), "192.0.2.1:51820") {
		t.Fatal("unexpected report")
	}
}
