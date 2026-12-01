package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/groups"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/rules"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/ports"
)

func TestConnectionResult(t *testing.T) {
	tests := []struct {
		name   string
		probe  SSHConnectResult
		result string
		detail string
	}{
		{"connected", SSHConnectResult{Status: CSConnected}, "CONNECTED", "SSH protocol and authentication were not tested"},
		{"refused", SSHConnectResult{Status: CSRefused}, "REFUSED", "connection was refused"},
		{"timeout", SSHConnectResult{Status: CSTimeout}, "TIMEOUT", "cause is unknown"},
		{"canceled", SSHConnectResult{Status: CSCancelled}, "CANCELED", "was canceled"},
		{"network unreachable", SSHConnectResult{Status: CSNetunreach}, "NETWORK_UNREACHABLE", "network unreachable"},
		{"host unreachable", SSHConnectResult{Status: CSHostunreach}, "HOST_UNREACHABLE", "host unreachable"},
		{"other error", SSHConnectResult{Status: CSError, Err: errors.New("test dial error")}, "ERROR", "test dial error"},
		{"error without details", SSHConnectResult{Status: CSError}, "ERROR", "connection attempt failed"},
		{"unknown status", SSHConnectResult{Status: SSHConnectStatus(-1)}, "UNKNOWN", "unrecognized status"},
	}
	for _, tt := range tests {
		for _, allowed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/allowed=%t", tt.name, allowed), func(t *testing.T) {
				result, explanation := connectionResult(tt.probe, allowed)
				if result != tt.result {
					t.Errorf("result = %q, want %q", result, tt.result)
				}
				permission := "BLOCKED"
				if allowed {
					permission = "ALLOWED"
				}
				for _, want := range []string{
					"Security groups: " + permission + " for --src.",
					tt.detail,
					"not bound to --src",
					"does not verify connectivity from --src",
				} {
					if !strings.Contains(explanation, want) {
						t.Errorf("explanation %q does not contain %q", explanation, want)
					}
				}
			})
		}
	}
}

func TestIsSSHAllowed(t *testing.T) {
	ssh := rules.SecGroupRule{
		Direction: "ingress", EtherType: "IPv4", Protocol: "tcp",
		PortRangeMin: 22, PortRangeMax: 22, RemoteIPPrefix: "192.0.2.0/24",
	}
	change := func(edit func(*rules.SecGroupRule)) rules.SecGroupRule {
		r := ssh
		edit(&r)
		return r
	}
	stateful := func(rs ...rules.SecGroupRule) groups.SecGroup {
		return groups.SecGroup{Stateful: true, Rules: rs}
	}
	stateless := func(rs ...rules.SecGroupRule) groups.SecGroup {
		return groups.SecGroup{Stateful: false, Rules: rs}
	}
	egress := func(min, max int) rules.SecGroupRule {
		return change(func(r *rules.SecGroupRule) {
			r.Direction, r.PortRangeMin, r.PortRangeMax = "egress", min, max
		})
	}
	v6 := change(func(r *rules.SecGroupRule) {
		r.EtherType, r.RemoteIPPrefix = "IPv6", "2001:db8::/64"
	})
	unrestricted := change(func(r *rules.SecGroupRule) { r.RemoteIPPrefix = "" })
	badCIDR := change(func(r *rules.SecGroupRule) { r.RemoteIPPrefix = "invalid" })

	type testCase struct {
		name    string
		source  string
		groups  []groups.SecGroup
		ids     []string
		allowed bool
		errText string
	}
	tests := []testCase{
		{name: "no attached groups"},
		{name: "empty group", groups: []groups.SecGroup{stateful()}},
		{name: "stateful ingress needs no egress", groups: []groups.SecGroup{stateful(ssh)}, allowed: true},
		{name: "source outside CIDR", source: "198.51.100.1", groups: []groups.SecGroup{stateful(ssh)}},
		{name: "single host matches", groups: []groups.SecGroup{stateful(change(func(r *rules.SecGroupRule) { r.RemoteIPPrefix = "192.0.2.10/32" }))}, allowed: true},
		{name: "single host misses", groups: []groups.SecGroup{stateful(change(func(r *rules.SecGroupRule) { r.RemoteIPPrefix = "192.0.2.11/32" }))}},
		{name: "stateful egress alone", groups: []groups.SecGroup{stateful(egress(22, 22))}},
		{name: "unrestricted remote", groups: []groups.SecGroup{stateful(unrestricted)}, allowed: true},
		{name: "port range includes SSH", groups: []groups.SecGroup{stateful(change(func(r *rules.SecGroupRule) { r.PortRangeMin, r.PortRangeMax = 1, 100 }))}, allowed: true},
		{name: "port range excludes SSH", groups: []groups.SecGroup{stateful(change(func(r *rules.SecGroupRule) { r.PortRangeMin, r.PortRangeMax = 23, 100 }))}},
		{name: "unrestricted TCP ports", groups: []groups.SecGroup{stateful(change(func(r *rules.SecGroupRule) { r.PortRangeMin, r.PortRangeMax = 0, 0 }))}, allowed: true},
		{name: "UDP does not allow SSH", groups: []groups.SecGroup{stateful(change(func(r *rules.SecGroupRule) { r.Protocol = "udp" }))}},
		{name: "IPv6 source matches", source: "2001:db8::10", groups: []groups.SecGroup{stateful(v6)}, allowed: true},
		{name: "IPv6 source outside CIDR", source: "2001:db8:1::10", groups: []groups.SecGroup{stateful(v6)}},
		{name: "IPv4 source cannot match unrestricted IPv6", groups: []groups.SecGroup{stateful(change(func(r *rules.SecGroupRule) { r.EtherType, r.RemoteIPPrefix = "IPv6", "" }))}},
		{name: "IPv6 source cannot match unrestricted IPv4", source: "2001:db8::10", groups: []groups.SecGroup{stateful(unrestricted)}},
		{name: "stateless ingress alone", groups: []groups.SecGroup{stateless(ssh)}},
		{name: "stateless egress alone", groups: []groups.SecGroup{stateless(egress(1024, 65535))}},
		{name: "stateless both directions", groups: []groups.SecGroup{stateless(ssh, egress(1024, 65535))}, allowed: true},
		{name: "stateless egress evaluated first", groups: []groups.SecGroup{stateless(egress(1024, 65535), ssh)}, allowed: true},
		{name: "stateless unrestricted egress", groups: []groups.SecGroup{stateless(ssh, egress(0, 0))}, allowed: true},
		{name: "stateless broader egress", groups: []groups.SecGroup{stateless(ssh, egress(1, 65535))}, allowed: true},
		{name: "stateless narrow egress", groups: []groups.SecGroup{stateless(ssh, egress(5000, 6000))}},
		{name: "stateless egress only port 22", groups: []groups.SecGroup{stateless(ssh, egress(22, 22))}},
		{name: "stateless egress misses lowest client port", groups: []groups.SecGroup{stateless(ssh, egress(1025, 65535))}},
		{name: "stateless egress misses highest client port", groups: []groups.SecGroup{stateless(ssh, egress(1024, 65534))}},
		{name: "stateless directions in separate groups", groups: []groups.SecGroup{stateless(ssh), stateless(egress(1024, 65535))}, allowed: true},
		// Current scope requires one rule to cover the assumed client port range.
		{name: "split egress coverage is unsupported", groups: []groups.SecGroup{stateless(ssh, egress(1024, 32767), egress(32768, 65535))}},
		{name: "allowance in second group", groups: []groups.SecGroup{stateful(), stateful(ssh)}, allowed: true},
		{name: "unattached allowing group ignored", groups: []groups.SecGroup{stateful(), stateful(ssh)}, ids: []string{"group-0"}},
		{name: "missing group", ids: []string{"missing"}, errText: "some security groups were not"},
		{name: "missing group before allowance", groups: []groups.SecGroup{stateful(ssh)}, ids: []string{"missing", "group-0"}, allowed: true},
		{name: "missing group after allowance", groups: []groups.SecGroup{stateful(ssh)}, ids: []string{"group-0", "missing"}, allowed: true},
		{name: "missing group with no allowance", groups: []groups.SecGroup{stateful()}, ids: []string{"group-0", "missing"}, errText: "some security groups were not"},
		{name: "malformed CIDR", groups: []groups.SecGroup{stateful(badCIDR)}, errText: "invalid CIDR"},
	}
	for _, protocol := range []string{"", "any", "0", "6"} {
		tests = append(tests, testCase{
			name: "protocol " + protocol,
			groups: []groups.SecGroup{stateful(change(func(r *rules.SecGroupRule) {
				r.Protocol = protocol
			}))},
			allowed: true,
		})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secgroups := make(map[string]groups.SecGroup)
			var ids []string
			for i, group := range tt.groups {
				id := fmt.Sprintf("group-%d", i)
				secgroups[id] = group
				ids = append(ids, id)
			}
			if tt.ids != nil {
				ids = tt.ids
			}
			source := tt.source
			if source == "" {
				source = "192.0.2.10"
			}
			allowed, err := securityGroupsAllowSSH(context.Background(), nil, net.ParseIP(source), ports.Port{SecurityGroups: ids}, secgroups)
			if allowed != tt.allowed {
				t.Errorf("allowed = %t, want %t (error: %v)", allowed, tt.allowed, err)
			}
			if tt.errText == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.errText != "" && (err == nil || !strings.Contains(err.Error(), tt.errText)) {
				t.Errorf("error = %v, want containing %q", err, tt.errText)
			}
		})
	}
}

func TestIsSSHAllowedRemoteLookups(t *testing.T) {
	tests := []struct {
		name        string
		remoteGroup bool
		portCount   int
		addresses   []string
		status      int
		allowed     bool
		wantErr     bool
	}{
		{name: "remote group member", remoteGroup: true, portCount: 1, allowed: true},
		{name: "multiple remote group members", remoteGroup: true, portCount: 2, allowed: true},
		{name: "remote group nonmember", remoteGroup: true},
		{name: "remote group lookup fails", remoteGroup: true, status: http.StatusForbidden, wantErr: true},
		{name: "address group matches later entry", addresses: []string{"198.51.100.0/24", "192.0.2.0/24"}, allowed: true},
		{name: "address group does not match", addresses: []string{"198.51.100.0/24"}},
		{name: "empty address group"},
		{name: "address group malformed entry", addresses: []string{"invalid"}, wantErr: true},
		{name: "valid match after malformed entry", addresses: []string{"invalid", "192.0.2.10/32"}, allowed: true},
		{name: "address group lookup fails", status: http.StatusNotFound, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if r.Method != http.MethodGet {
					t.Errorf("method = %s, want GET", r.Method)
				}
				w.Header().Set("Content-Type", "application/json")
				if tt.remoteGroup {
					if r.URL.Path != "/ports" || r.URL.Query().Get("security_groups") != "remote" || r.URL.Query().Get("fixed_ips") != "ip_address=192.0.2.10" {
						t.Errorf("unexpected port lookup: %s", r.URL)
					}
				} else if r.URL.Path != "/address-groups/remote" {
					t.Errorf("unexpected address group lookup: %s", r.URL)
				}
				if tt.status != 0 {
					w.WriteHeader(tt.status)
					fmt.Fprint(w, `{}`)
					return
				}
				var body any
				if tt.remoteGroup {
					matches := make([]map[string]any, tt.portCount)
					for i := range matches {
						matches[i] = map[string]any{"id": fmt.Sprintf("port-%d", i)}
					}
					body = map[string]any{"ports": matches}
				} else {
					body = map[string]any{"address_group": map[string]any{"id": "remote", "addresses": tt.addresses}}
				}
				if err := json.NewEncoder(w).Encode(body); err != nil {
					t.Errorf("encode response: %v", err)
				}
			}))
			defer server.Close()
			client := &gophercloud.ServiceClient{
				ProviderClient: &gophercloud.ProviderClient{HTTPClient: *server.Client()},
				Endpoint:       server.URL + "/",
			}
			rule := rules.SecGroupRule{Direction: "ingress", EtherType: "IPv4", Protocol: "tcp", PortRangeMin: 22, PortRangeMax: 22}
			if tt.remoteGroup {
				rule.RemoteGroupID = "remote"
			} else {
				rule.RemoteAddressGroupID = "remote"
			}
			allowed, err := securityGroupsAllowSSH(context.Background(), client, net.ParseIP("192.0.2.10"),
				ports.Port{SecurityGroups: []string{"target"}},
				map[string]groups.SecGroup{"target": {Stateful: true, Rules: []rules.SecGroupRule{rule}}})
			if allowed != tt.allowed || (err != nil) != tt.wantErr {
				t.Errorf("got (%t, %v), want allowed=%t, error=%t", allowed, err, tt.allowed, tt.wantErr)
			}
			if requests != 1 {
				t.Errorf("API requests = %d, want 1", requests)
			}
		})
	}
}
