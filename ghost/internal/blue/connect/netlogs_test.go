// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/connsdk"
)

// Real-world shaped samples for each B11/B12 format: each must convert,
// pass the collector's decoder, and carry the expected fields.
func TestNetworkAndCloudFormats(t *testing.T) {
	c := Context{Now: time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC), Host: "fw-1"}
	cases := []struct {
		f    Format
		line string
		want map[string]string // top-level fields or attrs.X
	}{
		{FormatFilterlog, `Dec 14 09:00:01 pfsense filterlog[4242]: 5,,,1000000103,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,203.0.113.9,192.168.1.10,51234,22,0,S,123,,64240,,mss`,
			map[string]string{"action": "net.firewall.block", "outcome": "failure", "src_ip": "203.0.113.9", "dst_ip": "192.168.1.10", "attrs.proto": "tcp"}},
		{FormatFilterlog, `5,,,1000000103,igb0,match,pass,out,6,0x00,0x00000,64,udp,17,48,2001:db8::1,2001:db8::53,5353,53,48`,
			map[string]string{"action": "net.firewall.pass", "dst_ip": "2001:db8::53"}},
		{FormatFortigate, `date=2026-12-14 time=09:00:02 devname="FGT-HQ" devid="FG100" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.0.0.5 srcport=51000 dstip=198.51.100.7 dstport=443 proto=6 action="deny" service="HTTPS"`,
			map[string]string{"host": "fgt-hq", "action": "net.firewall.deny", "outcome": "failure", "attrs.proto": "tcp"}},
		{FormatFortigate, `date=2026-12-14 time=09:00:03 devname="FGT-HQ" logid="0101039426" type="event" subtype="vpn" action="tunnel-up" remip=203.0.113.50 user="alice" msg="SSL tunnel established"`,
			map[string]string{"kind": "auth", "action": "vpn.tunnel-up", "user": "alice", "src_ip": "203.0.113.50"}},
		{FormatMikroTik, `09:00:04 firewall,info drop-ssh input: in:ether1 out:(unknown 0), src-mac 00:11:22:33:44:55, proto TCP (SYN), 203.0.113.9:40000->10.0.0.1:22, len 60`,
			map[string]string{"action": "net.firewall.block", "src_ip": "203.0.113.9", "attrs.interface": "ether1"}},
		{FormatDNS, `14-Dec-2026 09:00:05.123 queries: info: client @0x7f00 10.0.0.5#53412 (evil.example): query: evil.example IN A +E(0)K (10.0.0.1)`,
			map[string]string{"action": "dns.query", "src_ip": "10.0.0.5", "attrs.query": "evil.example", "attrs.qtype": "a"}},
		{FormatDNS, `Dec 14 09:00:06 dnsmasq[811]: query[AAAA] update.example from 192.168.1.20`,
			map[string]string{"attrs.query": "update.example", "src_ip": "192.168.1.20"}},
		{FormatOpenVPN, `2026-12-14 09:00:07 203.0.113.70:41000 [bob] Peer Connection Initiated with [AF_INET]203.0.113.70:41000`,
			map[string]string{"action": "vpn.login", "outcome": "success", "user": "bob"}},
		{FormatOpenVPN, `2026-12-14 09:00:08 203.0.113.71:41001 TLS Auth Error: Auth Username/Password verification failed for peer`,
			map[string]string{"outcome": "failure", "src_ip": "203.0.113.71"}},
		{FormatSquid, `1797238809.123    120 10.0.0.8 TCP_DENIED/403 3900 CONNECT pastebin.example:443 carol HIER_NONE/- text/html`,
			map[string]string{"action": "proxy.request", "outcome": "failure", "user": "carol"}},
		{FormatK8sAudit, `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Request","auditID":"a-1","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/prod/pods/web/exec?command=sh","verb":"create","user":{"username":"dev@ex.com"},"sourceIPs":["10.1.2.3"],"objectRef":{"resource":"pods","namespace":"prod","name":"web","subresource":"exec"},"responseStatus":{"code":101},"stageTimestamp":"2026-12-14T09:00:09.000000Z"}`,
			map[string]string{"action": "k8s.api.create", "attrs.resource": "pods/exec", "user": "dev@ex.com"}},
		{FormatGuardDuty, `{"detail-type":"GuardDuty Finding","detail":{"id":"gd1","accountId":"123456789012","region":"eu-west-3","type":"UnauthorizedAccess:EC2/SSHBruteForce","title":"SSH brute force","severity":8,"updatedAt":"2026-12-14T09:00:10Z","resource":{"instanceDetails":{"instanceId":"i-0abc"}},"service":{"action":{"networkConnectionAction":{"remoteIpDetails":{"ipAddressV4":"198.51.100.9"}}}}}}`,
			map[string]string{"host": "i-0abc", "attrs.edr_severity": "high", "src_ip": "198.51.100.9"}},
		{FormatAWSConfig, `{"configurationItem":{"awsAccountId":"123456789012","resourceType":"AWS::S3::Bucket","resourceId":"backups","configurationItemStatus":"OK","configurationStateId":1797238809,"configurationItemCaptureTime":"2026-12-14T09:00:11Z","awsRegion":"eu-west-3"}}`,
			map[string]string{"host": "123456789012", "attrs.resource_type": "AWS::S3::Bucket"}},
	}
	for _, tc := range cases {
		a, ok := AdapterFor(tc.f)
		if !ok {
			t.Fatalf("%s: no adapter", tc.f)
		}
		out, ok := a([]byte(tc.line), c)
		if !ok {
			t.Fatalf("%s: not converted: %s", tc.f, tc.line)
		}
		if _, err := monitor.Decode(out, c.Now, monitor.Limits{}.WithDefaults()); err != nil {
			t.Fatalf("%s: refused by the collector: %v\n%s", tc.f, err, out)
		}
		var m map[string]any
		_ = json.Unmarshal(out, &m)
		for k, v := range tc.want {
			got := m[k]
			if a, ok := strings.CutPrefix(k, "attrs."); ok {
				got = m["attrs"].(map[string]any)[a]
			}
			if got != v {
				t.Errorf("%s: %s = %v, want %s\n%s", tc.f, k, got, v, out)
			}
		}
		if _, ok := a([]byte("garbage line"), c); ok {
			t.Errorf("%s: garbage converted", tc.f)
		}
	}
}

func TestFilesNeedHost(t *testing.T) {
	env := map[string]string{EnvFiles: "source=fw,format=filterlog,path=/var/log/filter.log"}
	if _, err := FromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("filterlog without host accepted")
	}
}

func TestAPIsFromEnv(t *testing.T) {
	env := map[string]string{
		EnvAPIs:                   "source=entra,resource=entra-signins,tenant=t1,client=app,secret=GHOST_BLUE_SECRET_ENTRA;source=az,resource=azure-activity,tenant=t1,client=app,secret=GHOST_BLUE_SECRET_ENTRA,subscription=00000000-0000-0000-0000-000000000001,every=300",
		"GHOST_BLUE_SECRET_ENTRA": "hunter2",
	}
	specs, err := FromEnv(func(k string) string { return env[k] })
	if err != nil || len(specs) != 2 || specs[1].Interval != 5*time.Minute {
		t.Fatalf("specs: %v %v", specs, err)
	}
	for _, s := range specs {
		if strings.Contains(s.String(), "hunter2") {
			t.Fatal("secret in the description")
		}
	}
	for _, bad := range []string{
		"source=x,resource=entra-signins,tenant=t,client=c,secret=HOME",                                            // arbitrary variable
		"source=x,resource=nope,tenant=t,client=c,secret=GHOST_BLUE_SECRET_ENTRA",                                  // unknown resource
		"source=x,resource=azure-activity,tenant=t,client=c,secret=GHOST_BLUE_SECRET_ENTRA",                        // no subscription
		"source=x,resource=k8s-pods,secret=GHOST_BLUE_SECRET_ENTRA",                                                // no API server
		"source=x,resource=entra-audit,tenant=t,client=c,secret=GHOST_BLUE_SECRET_ENTRA,base=http://graph.example", // not https
	} {
		env[EnvAPIs] = bad
		if _, err := FromEnv(func(k string) string { return env[k] }); err == nil {
			t.Errorf("accepted: %s", bad)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Fatal("secret in an error")
		}
	}
}

func TestAzureAndKubernetesPaging(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			_ = r.ParseForm()
			if r.Form.Get("scope") != "http://"+r.Host+"/.default" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
		case strings.Contains(r.URL.Path, "/eventtypes/management/values"):
			if r.URL.Query().Get("api-version") == "" || !strings.Contains(r.URL.Query().Get("$filter"), "eventTimestamp ge '") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"value":[{"eventDataId":"e1","subscriptionId":"00000000-0000-0000-0000-000000000001","caller":"Admin@ex.com","eventTimestamp":"2026-12-14T08:00:00Z","operationName":{"value":"Microsoft.Authorization/roleAssignments/write","localizedValue":"Create role assignment"},"status":{"value":"Succeeded"}}]}`))
		case r.URL.Path == "/api/v1/pods":
			if r.Header.Get("Authorization") != "Bearer sa-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.URL.Query().Get("continue") == "" {
				_, _ = w.Write([]byte(`{"items":[{"metadata":{"uid":"u1","name":"web","namespace":"prod","resourceVersion":"7"},"spec":{"nodeName":"node-a","containers":[{"image":"nginx:1.27","securityContext":{"privileged":true}}]},"status":{"phase":"Running"}}],"metadata":{"continue":"c2"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"uid":"u2","name":"db","namespace":"prod","resourceVersion":"9"},"spec":{"nodeName":"node-b","containers":[{"image":"postgres:17"}]}}],"metadata":{}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	clk := gClock{time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)}
	cfg := func() connsdk.Config {
		return connsdk.Config{StateDir: t.TempDir(), Sleep: func(context.Context, time.Duration) error { return nil }}
	}
	az, err := NewGraphSource("az", GraphConfig{Resource: "azure-activity", Tenant: "t", ClientID: "c", Secret: "s",
		Subscription: "00000000-0000-0000-0000-000000000001", Base: srv.URL, Login: srv.URL}, cfg(), clk)
	if err != nil {
		t.Fatal(err)
	}
	b, err := az.Next(context.Background())
	if err != nil || len(b) != 1 || !strings.Contains(string(b[0]), `"user":"admin@ex.com"`) {
		t.Fatalf("azure: %v %s", err, b)
	}
	k8s, err := NewGraphSource("k8s", GraphConfig{Resource: "k8s-pods", Secret: "sa-token", Base: srv.URL}, cfg(), clk)
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	for i := 0; i < 2; i++ {
		b, err := k8s.Next(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range b {
			all = append(all, string(r))
		}
	}
	if len(all) != 2 || !strings.Contains(all[0], `"privileged":"true"`) || !strings.Contains(all[1], `"host":"node-b"`) {
		t.Fatalf("kubernetes: %v", all)
	}
}
