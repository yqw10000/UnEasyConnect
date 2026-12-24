package easyconnect

import (
	"net/netip"
	"strings"
	"testing"

	diag "uneasyconnect/internal/diagnostic"
)

func TestPolicyInlinePortConstraints(t *testing.T) {
	const data = `<Resource><Rcs>
	<Rc type="1" proto="0" host="192.0.2.1:;https://private.example:/path" port="443;8000~8010"/>
	<Rc type="2" proto="1" host="udp.example:" port="53~53"/>
	<Rc type="1" proto="0" host="192.0.2.4:8080" port="8000~8100"/>
	<Rc type="1" proto="0" host="192.0.2.5:8443"/>
	</Rcs><Dns data="1:private.example:192.0.2.2"/></Resource>`
	var log strings.Builder
	ctx := diag.WithSink(t.Context(), func(s string) { log.WriteString(s) })
	p, err := parsePolicyWithContext(diag.Start(ctx, "easyconnect"), []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "easyconnect.policy result=ok rules=5 empty_inline_ports=3") ||
		strings.Contains(log.String(), "private.example") || strings.Contains(log.String(), "192.0.2.") {
		t.Fatal(log.String())
	}
	if err := p.Learn("udp.example", netip.MustParseAddr("192.0.2.3"), 60); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ip     string
		proto  byte
		lo, hi uint16
	}{
		{"192.0.2.1", 6, 443, 443},
		{"192.0.2.2", 6, 8000, 8010},
		{"192.0.2.3", 17, 53, 53},
		{"192.0.2.4", 6, 8080, 8080},
		{"192.0.2.5", 6, 8443, 8443},
	} {
		for _, proto := range []byte{1, 6, 17} {
			for _, port := range []uint16{0, 53, 80, 443, 8443, tc.lo - 1, tc.lo, tc.hi, tc.hi + 1, 65535} {
				want := proto == tc.proto && port >= tc.lo && port <= tc.hi
				if p.Allow(policyPacket(tc.ip, proto, port)) != want {
					t.Fatalf("%s proto=%d port=%d want=%v", tc.ip, proto, port, want)
				}
			}
		}
	}
}

func TestPolicyRejectsInvalidPortsWithoutLeakingResources(t *testing.T) {
	for _, tc := range []struct {
		name, attrs, reason string
		item                string
	}{
		{"missing", `proto="0" host="private.example:"`, "missing_port_constraints", "1"},
		{"empty", `proto="1" host="https://private.example:/secret" port=""`, "missing_port_constraints", "1"},
		{"missing protocol", `host="private.example:" port="443"`, "missing_port_constraints", "1"},
		{"empty item", `proto="0" host="first;private.example:" port="80;"`, "invalid_port_range", "2"},
		{"count", `proto="0" host="first;private.example:" port="80"`, "count_mismatch", "2"},
		{"reversed", `proto="0" host="private.example:" port="443~80"`, "invalid_port_range", "1"},
		{"overflow", `proto="0" host="private.example:" port="65536"`, "invalid_port_range", "1"},
		{"missing bound", `proto="0" host="private.example:" port="~443"`, "invalid_port_range", "1"},
		{"malformed", `proto="0" host="private.example:secret" port="443"`, "invalid_inline_port", "1"},
		{"bad URL", `proto="0" host="https://private.example:secret/path" port="443"`, "invalid_url", "1"},
		{"overflow inline", `proto="0" host="private.example:65536" port="443"`, "invalid_inline_port", "1"},
		{"conflict", `proto="0" host="private.example:8443" port="443~445"`, "port_conflict", "1"},
		{"missing host", `proto="0" host=":" port="443"`, "invalid_host_port", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log strings.Builder
			ctx := diag.WithSink(t.Context(), func(s string) { log.WriteString(s) })
			data := `<Resource><Rcs><Rc type="1" proto="0" host="192.0.2.1" port="80"/><Rc type="2" ` + tc.attrs + `/></Rcs></Resource>`
			p, err := parsePolicyWithContext(diag.Start(ctx, "easyconnect"), []byte(data))
			if err == nil || p != nil {
				t.Fatal("invalid resource did not reject entire policy")
			}
			if !strings.Contains(log.String(), "easyconnect.policy result=failed record=2 item="+tc.item+" reason="+tc.reason) {
				t.Fatal(log.String())
			}
			_, event, _ := strings.Cut(log.String(), "easyconnect.policy ")
			for _, secret := range []string{"private.example", "secret", "192.0.2.1", "8443", "65536", "<Rc"} {
				if strings.Contains(event+err.Error(), secret) {
					t.Fatalf("sensitive value in diagnostic or error: %v %s", err, log.String())
				}
			}
		})
	}
}
