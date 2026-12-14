package ops

import "testing"

func TestParseSystemctlShowAndHistory(t *testing.T) {
	d := parseSystemctlShow("Id=nginx.service\nNRestarts=3\nMemoryCurrent=18446744073709551615\nEnvironment=DB_PASSWORD=hunter2\nAfter=network.target sysinit.target\nResult=exit-code\n")
	if d["Id"] != "nginx.service" || d["NRestarts"] != int64(3) || d["Result"] != "exit-code" || len(d["After"].([]string)) != 2 {
		t.Fatalf("%v", d)
	}
	if _, ok := d["Environment"]; ok {
		t.Fatal("Environment must never be returned")
	}
	if _, ok := d["MemoryCurrent"]; ok {
		t.Fatal("[not set] memory should be omitted")
	}
	h := parseSvcHistory(`{"MESSAGE_ID":"be02cf6855d2428ba40df7e9d022f03d","UNIT":"app.service","__REALTIME_TIMESTAMP":"1765700000000000","MESSAGE":"app.service: Failed with result 'exit-code'."}
{"MESSAGE_ID":"5eb03494b6584870a536b337290809b3","UNIT":"app.service","__REALTIME_TIMESTAMP":"1765699990000000","MESSAGE":"app.service: Scheduled restart job, restart counter is at 2."}
not json`)
	if len(h) != 2 || h[0].Kind != "failed" || h[1].Kind != "restart" || h[0].Unit != "app.service" {
		t.Fatalf("%+v", h)
	}
}
