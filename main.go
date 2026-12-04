package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack"

	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/servers"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/floatingips"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/routers"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/addressgroups"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/groups"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/rules"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/networks"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/ports"
)

// OperationTimeout limits each API operation, including all pages of a list.
const OperationTimeout = 30 * time.Second

func fetchSecurityGroupsByID(ctx context.Context,
	networkClient *gophercloud.ServiceClient,
) (map[string]groups.SecGroup, error) {
	ctx, cancel := context.WithTimeout(ctx, OperationTimeout)
	defer cancel()
	pager, err := groups.List(networkClient, groups.ListOpts{}).AllPages(ctx)
	if err != nil {
		return nil, err
	}
	allgroups, err := groups.ExtractGroups(pager)
	if err != nil {
		return nil, err
	}
	m := make(map[string]groups.SecGroup, len(allgroups))
	for _, group := range allgroups {
		m[group.ID] = group
	}
	return m, nil
}

func matchesIPFamily(ip net.IP, ver string) bool {
	if ip.To4() != nil {
		return ver == "IPv4"
	}
	return ip.To16() != nil && ver == "IPv6"
}

func ruleMatchesRemoteIP(ctx context.Context, networkClient *gophercloud.ServiceClient, srcIP net.IP,
	rule rules.SecGroupRule,
) (bool, error) {
	if !matchesIPFamily(srcIP, rule.EtherType) {
		return false, nil
	}
	if len(rule.RemoteIPPrefix) > 0 {
		_, ipnet, err := net.ParseCIDR(rule.RemoteIPPrefix)
		if err != nil {
			return false, err
		}
		return ipnet.Contains(srcIP), nil
	}
	if len(rule.RemoteGroupID) > 0 {
		matchingPorts, err := listPorts(ctx, networkClient,
			ports.ListOpts{
				SecurityGroups: []string{rule.RemoteGroupID},
				FixedIPs:       []ports.FixedIPOpts{{IPAddress: srcIP.String()}},
			})
		if err != nil {
			return false, err
		}
		return len(matchingPorts) > 0, nil
	}
	if len(rule.RemoteAddressGroupID) > 0 {
		ctx, cancel := context.WithTimeout(ctx, OperationTimeout)
		defer cancel()
		addrgroup, err := addressgroups.Get(ctx, networkClient,
			rule.RemoteAddressGroupID).Extract()
		if err != nil {
			return false, fmt.Errorf("failed to extract address group(%s): %w",
				rule.RemoteAddressGroupID, err)
		}

		// Keep parse errors unless another entry conclusively matches.
		var parserr error
		for _, addr := range addrgroup.Addresses {
			_, ipnet, err := net.ParseCIDR(addr)
			if err != nil {
				parserr = err
				continue
			}
			if ipnet.Contains(srcIP) {
				return true, nil
			}
		}
		return false, parserr
	}
	// No remote selector means any address of the matching IP family.
	return true, nil
}

// securityGroupsAllowSSH checks SSH permission across the port's attached groups.
// An error means the rules could not be fully evaluated.
func securityGroupsAllowSSH(ctx context.Context, networkClient *gophercloud.ServiceClient, srcIP net.IP, port ports.Port,
	secgroups map[string]groups.SecGroup,
) (bool, error) {
	var (
		slingress bool // Stateless rules permit incoming SSH.
		slegress  bool // Stateless rules permit replies to the assumed client port range.
	)
	var groups404 bool // At least one attached group was not retrieved.
	for _, gid := range port.SecurityGroups {
		group, ok := secgroups[gid]
		if !ok {
			groups404 = true
			continue
		}
		for _, rule := range group.Rules {
			sshport := (rule.PortRangeMin == 0 && rule.PortRangeMax == 0) || rule.PortRangeMin <= 22 && rule.PortRangeMax >= 22
			// One rule must cover all assumed client source ports; ranges are not merged.
			clientport := (rule.PortRangeMin == 0 && rule.PortRangeMax == 0) || (rule.PortRangeMin <= 1024 && rule.PortRangeMax >= 65535)
			tcpallowed := rule.Protocol == "tcp" || len(rule.Protocol) == 0 || rule.Protocol == "any" || rule.Protocol == "0" || rule.Protocol == "6"
			if !tcpallowed {
				continue
			}
			allow, err := ruleMatchesRemoteIP(ctx, networkClient, srcIP, rule)
			if err != nil {
				return false, err
			}
			if !allow {
				continue
			}
			// Stateful ingress rules automatically permit return traffic.
			if group.Stateful && rule.Direction == "ingress" && sshport {
				return true, nil
			}
			if !group.Stateful {
				switch rule.Direction {
				case "ingress":
					if sshport {
						slingress = true
					}
				case "egress":
					if clientport {
						slegress = true
					}
				}
			}
			if slingress && slegress {
				return true, nil
			}
		}
	}
	if groups404 {
		return false, fmt.Errorf("cannot determine SSH access: some security groups were not" +
			" found and could not be checked")
	}
	return false, nil
}

func findFloatingIP(ctx context.Context, networkClient *gophercloud.ServiceClient, ip net.IP) (*floatingips.FloatingIP, error) {
	ctx, cancel := context.WithTimeout(ctx, OperationTimeout)
	defer cancel()
	allPages, err := floatingips.List(networkClient, floatingips.ListOpts{FloatingIP: ip.String()}).AllPages(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list floating IPs: %w", err)
	}
	allFloatingIPs, err := floatingips.ExtractFloatingIPs(allPages)
	if err != nil {
		return nil, fmt.Errorf("failed to extract floating IPs: %w", err)
	}
	if len(allFloatingIPs) == 0 {
		return nil, nil
	}
	return &allFloatingIPs[0], nil
}

func findRouterAndNetwork(ctx context.Context, networkClient *gophercloud.ServiceClient,
	ip *floatingips.FloatingIP,
) (*routers.Router, *networks.Network, error) {
	if ip == nil {
		return nil, nil, nil
	}
	tmctx, cancel := context.WithTimeout(ctx, OperationTimeout)
	defer cancel()
	router, err := routers.Get(tmctx, networkClient, ip.RouterID).Extract()
	if err != nil {
		return nil, nil, err
	}
	tmctx, cancel = context.WithTimeout(ctx, OperationTimeout)
	defer cancel()
	network, err := networks.Get(tmctx, networkClient, ip.FloatingNetworkID).Extract()
	if err != nil {
		return nil, nil, err
	}
	return router, network, nil
}

func listPorts(ctx context.Context, networkClient *gophercloud.ServiceClient, opts ports.ListOpts) ([]ports.Port, error) {
	ctx, cancel := context.WithTimeout(ctx, OperationTimeout)
	defer cancel()
	allPages, err := ports.List(networkClient, opts).AllPages(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list ports: %w", err)
	}
	allPorts, err := ports.ExtractPorts(allPages)
	if err != nil {
		return nil, fmt.Errorf("failed to extract ports: %w", err)
	}
	return allPorts, nil
}

// resolveDestinationPort resolves a floating IP to its port, falling back to fixed IP lookup.
// Multiple fixed-IP matches are ambiguous and return an error.
func resolveDestinationPort(ctx context.Context, networkClient *gophercloud.ServiceClient, ip net.IP,
	floatingIP *floatingips.FloatingIP,
) (ports.Port, error) {
	if ip == nil {
		return ports.Port{}, fmt.Errorf("invalid IP address")
	}
	if floatingIP != nil {
		if floatingIP.PortID == "" {
			return ports.Port{}, fmt.Errorf("port not found for floating IP: %s", ip)
		}
		ctx, cancel := context.WithTimeout(ctx, OperationTimeout)
		defer cancel()
		port, err := ports.Get(ctx, networkClient, floatingIP.PortID).Extract()
		if err != nil {
			return ports.Port{}, fmt.Errorf("failed to get port for floating IP %s: %w", ip, err)
		}
		return *port, nil
	}
	allPorts, err := listPorts(ctx, networkClient, ports.ListOpts{FixedIPs: []ports.FixedIPOpts{{IPAddress: ip.String()}}})
	if err != nil {
		return ports.Port{}, err
	}
	switch {
	case len(allPorts) == 0:
		return ports.Port{}, fmt.Errorf("port not found for IP: %s", ip)
	case len(allPorts) > 1:
		portIDs := make([]string, len(allPorts))
		for i, port := range allPorts {
			portIDs[i] = port.ID
		}
		return ports.Port{}, fmt.Errorf("multiple ports match IP: %s (port IDs: %v)", ip, portIDs)
	default:
		return allPorts[0], nil
	}
}

func resolveServerStatus(ctx context.Context, computeClient *gophercloud.ServiceClient, port ports.Port) (string, error) {
	if !strings.HasPrefix(port.DeviceOwner, "compute:") {
		return "", fmt.Errorf("port device owner is not compute instance but \"%s\"",
			port.DeviceOwner)
	}
	ctx, cancel := context.WithTimeout(ctx, OperationTimeout)
	server, err := servers.Get(ctx, computeClient, port.DeviceID).Extract()
	cancel()
	if err != nil {
		return "", err
	}
	return server.Status, nil
}

type SSHConnectStatus int

func (s SSHConnectStatus) String() string {
	switch s {
	case CSConnected:
		return "CONNECTED"
	case CSRefused:
		return "REFUSED"
	case CSTimeout:
		return "TIMEOUT"
	case CSCancelled:
		return "CANCELED"
	case CSNetunreach:
		return "NETWORK_UNREACHABLE"
	case CSHostunreach:
		return "HOST_UNREACHABLE"
	case CSError:
		return "ERROR"
	case CSUnknown:
		return "UNKNOWN"
	default:
		return "UNKNOWN"
	}
}

const (
	CSConnected = iota
	CSRefused
	CSTimeout
	CSCancelled
	CSNetunreach
	CSHostunreach
	CSError
	CSUnknown
)

type SSHConnectResult struct {
	Status SSHConnectStatus
	Err    error
}

func (s SSHConnectResult) String() string {
	status := s.Status.String()
	if s.Status == CSError {
		status = fmt.Sprintf("%s(%v)", status, s.Err)
	}
	return status
}

type ResultOutput struct {
	SrcIP        net.IP
	DstIP        net.IP
	SSHResult    SSHConnectResult
	Policy       bool
	DstPortID    string
	ServerStatus string
	Explanation  string
	FloatingIP   *floatingips.FloatingIP
	Router       *routers.Router
	Network      *networks.Network
}

func trySSHConnect(ctx context.Context, dstIP net.IP) SSHConnectResult {
	tmctx, cancel := context.WithTimeout(ctx, OperationTimeout)
	defer cancel()
	var d net.Dialer
	addr := net.JoinHostPort(dstIP.String(), "22")
	conn, err := d.DialContext(tmctx, "tcp", addr)
	switch {
	case err == nil:
		conn.Close()
		return SSHConnectResult{Status: CSConnected}
	case errors.Is(err, syscall.ECONNREFUSED):
		return SSHConnectResult{Status: CSRefused}
	case errors.Is(err, context.DeadlineExceeded):
		return SSHConnectResult{Status: CSTimeout}
	case errors.Is(err, context.Canceled):
		return SSHConnectResult{Status: CSCancelled}
	case errors.Is(err, syscall.ENETUNREACH):
		return SSHConnectResult{Status: CSNetunreach}
	case errors.Is(err, syscall.EHOSTUNREACH):
		return SSHConnectResult{Status: CSHostunreach}
	default:
		return SSHConnectResult{Status: CSError, Err: err}
	}
}

func exitWithUnknownResult(srcIP, dstIP net.IP, dstPortID string) {
	ro := ResultOutput{
		SrcIP:        srcIP,
		DstIP:        dstIP,
		SSHResult:    SSHConnectResult{Status: CSUnknown, Err: nil},
		DstPortID:    dstPortID,
		ServerStatus: "unknown",
		Explanation:  "The security group rules could not be fully evaluated. TCP probe was not run.",
	}
	printResult(&ro)
	os.Exit(1)
}

func printResult(r *ResultOutput) {
	dstIP := r.DstIP.String()
	if r.FloatingIP != nil {
		dstIP += " (floating IP)"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "SSH diagnostic result: %s\n", r.SSHResult.Status.String())
	fmt.Fprintf(&b, "Source for security group evaluation: %s\n", r.SrcIP)
	fmt.Fprintf(&b, "Destination: %s (TCP port 22)\n", dstIP)
	if r.FloatingIP != nil {
		fmt.Fprintf(&b, "Fixed IP: %s\n", r.FloatingIP.FixedIP)
	}
	if r.Router != nil {
		adminStateUp := "DOWN"
		if r.Router.AdminStateUp {
			adminStateUp = "UP"
		}
		fmt.Fprintf(&b, "Router: %s (admin %s)\n", r.Router.Name, adminStateUp)
	}
	if r.Network != nil {
		fmt.Fprintf(&b, "External network: %s\n", r.Network.Name)
	}
	fmt.Fprintf(&b, "Network port: %s\n", r.DstPortID)
	fmt.Fprintf(&b, "Server status: %s\n", r.ServerStatus)
	b.WriteString(r.Explanation)

	fmt.Println(b.String())
}

func parseArgs() (srcIP net.IP, dstIP net.IP, watchSeconds int) {
	src := flag.String("src", "", "Source IP address as seen by the destination security group (required)")
	dst := flag.String("dst", "", "Destination private or floating IP address (required)")
	watch := flag.Int("watch", 0, "Repeat checks every N seconds (optional; 0 runs once)")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: %s --src IP --dst IP [--watch SECONDS]\n\nChecks whether OpenStack security groups permit SSH (TCP port 22) "+
			"from the source to the destination.\n"+
			"--src is used for security group evaluation only.\n"+
			"It does not bind the TCP probe to that address.\n"+
			"For stateless security groups, assumes client source ports 1024-65535 and requires one egress rule to cover the entire range.\n"+
			"Uses OS_* environment variables for authentication and makes no infrastructure changes.\n\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	srcIP = net.ParseIP(*src)
	dstIP = net.ParseIP(*dst)
	if srcIP == nil || dstIP == nil || flag.NArg() != 0 {
		fmt.Fprintln(flag.CommandLine.Output(), "Both --src and --dst must be provided as valid IP addresses; positional arguments are not accepted.")
		flag.Usage()
		os.Exit(2)
	}
	if *watch < 0 || int64(*watch) > int64((1<<63-1)/time.Second) {
		fmt.Fprintln(flag.CommandLine.Output(), "--watch must be a non-negative integer number of seconds.")
		flag.Usage()
		os.Exit(2)
	}
	watchSeconds = *watch
	return
}

func connectionResult(r SSHConnectResult, sgallow bool) string {
	explanation := "Security groups: BLOCKED for --src. "
	if sgallow {
		explanation = "Security groups: ALLOWED for --src. "
	}
	switch r.Status {
	case CSConnected:
		explanation += "TCP port 22 accepted a connection; SSH protocol and authentication were not tested."
	case CSRefused:
		explanation += "The TCP connection was refused."
	case CSTimeout:
		explanation += "The TCP connection attempt timed out; the cause is unknown."
	case CSCancelled:
		explanation += "The TCP connection attempt was canceled."
	case CSNetunreach:
		explanation += "The TCP probe reported the network unreachable."
	case CSHostunreach:
		explanation += "The TCP probe reported the host unreachable."
	case CSError:
		explanation += "The TCP connection attempt failed."
		if r.Err != nil {
			explanation += fmt.Sprintf(" Error: %v.", r.Err)
		}
	default:
		explanation += "The TCP probe returned an unrecognized status."
	}
	explanation += "\nThe TCP probe uses this machine's routing and is not bound to --src; its result does not verify connectivity from --src."
	return explanation
}

func takeSnapshot(ctx context.Context, networkClient *gophercloud.ServiceClient,
	computeClient *gophercloud.ServiceClient, srcIP, dstIP net.IP,
) (*ResultOutput, error) {
	secgroups, err := fetchSecurityGroupsByID(ctx, networkClient)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch security groups: %w", err)
	}
	floatingIP, err := findFloatingIP(ctx, networkClient, dstIP)
	if err != nil {
		return nil, fmt.Errorf("failed to check whether IP is floating IP: %w", err)
	}
	dstPort, err := resolveDestinationPort(ctx, networkClient, dstIP, floatingIP)
	if err != nil {
		return nil, fmt.Errorf("failed to find port: %w", err)
	}
	router, network, err := findRouterAndNetwork(ctx, networkClient, floatingIP)
	if err != nil {
		return nil, fmt.Errorf("failed to extract network and router from floating IP: %w", err)
	}
	serverStatus, err := resolveServerStatus(ctx, computeClient, dstPort)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve status of server: %s, error: %w",
			dstPort.DeviceID, err)
	}
	allowed, err := securityGroupsAllowSSH(ctx, networkClient, srcIP, dstPort, secgroups)
	if err != nil {
		return nil, fmt.Errorf("failed to check SSH allowance: %w", err)
	}
	connResult := trySSHConnect(ctx, dstIP)
	explanation := connectionResult(connResult, allowed)
	return &ResultOutput{
		SrcIP:        srcIP,
		DstIP:        dstIP,
		SSHResult:    connResult,
		Policy:       allowed,
		DstPortID:    dstPort.ID,
		ServerStatus: serverStatus,
		Explanation:  explanation,
		FloatingIP:   floatingIP,
		Router:       router,
		Network:      network,
	}, nil
}

func snapshotStatus(curr, prev *ResultOutput) string {
	policy2str := func(p bool) string {
		policy := "BLOCKED"
		if p {
			policy = "ALLOW"
		}
		return policy
	}
	var changes []string
	if prev != nil {
		if prev.ServerStatus != curr.ServerStatus {
			changes = append(changes, fmt.Sprintf("Instance changed: %s -> %s",
				prev.ServerStatus, curr.ServerStatus))
		}
		if prev.SSHResult.Status != curr.SSHResult.Status {
			changes = append(changes, fmt.Sprintf("TCP changed: %s -> %s",
				prev.SSHResult.Status, curr.SSHResult.Status))
		}
		if prev.Policy != curr.Policy {
			changes = append(changes, fmt.Sprintf("Policy changed: %s -> %s",
				policy2str(prev.Policy), policy2str(curr.Policy)))
		}
	}
	if len(changes) > 0 {
		return strings.Join(changes, ";")
	}
	return fmt.Sprintf("Instance %s | Policy %s | TCP %s",
		curr.ServerStatus, policy2str(curr.Policy), curr.SSHResult)
}

func main() {
	srcIP, dstIP, watchSeconds := parseArgs()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	opts, err := openstack.AuthOptionsFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to read env: %v\n", err)
		exitWithUnknownResult(srcIP, dstIP, "unknown")
	}
	opts.AllowReauth = true
	authCtx, cancelAuth := context.WithTimeout(ctx, OperationTimeout)
	providerClient, err := openstack.AuthenticatedClient(authCtx, opts)
	cancelAuth()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to authenticate: %v\n", err)
		exitWithUnknownResult(srcIP, dstIP, "unknown")
	}
	networkClient, err := openstack.NewNetworkV2(providerClient, gophercloud.EndpointOpts{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to create network client: %v\n", err)
		exitWithUnknownResult(srcIP, dstIP, "unknown")
	}
	computeClient, err := openstack.NewComputeV2(providerClient, gophercloud.EndpointOpts{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create compute client: %v\n", err)
		exitWithUnknownResult(srcIP, dstIP, "unknown")
	}
	log.SetFlags(log.Flags() & ^log.Ldate)
	prevSnapshot, err := takeSnapshot(ctx, networkClient, computeClient, srcIP, dstIP)
	var printedSnapshot bool
	if err != nil {
		log.Printf("Check failed: %v\n", err)
		if watchSeconds == 0 {
			exitWithUnknownResult(srcIP, dstIP, "unknown")
		}
	} else {
		printResult(prevSnapshot)
		printedSnapshot = true
	}
	if watchSeconds == 0 {
		return
	}
	fmt.Printf("Watching for changes every %d seconds. Press Ctrl-C to stop.\n", watchSeconds)
	ticker := time.NewTicker(time.Duration(watchSeconds) * time.Second)
	defer ticker.Stop()
_loop:
	for {
		select {
		case <-ctx.Done():
			fmt.Println("Exiting....")
			break _loop
		case <-ticker.C:
			if currSnapshot, err := takeSnapshot(ctx, networkClient, computeClient, srcIP, dstIP); err != nil {
				log.Printf("Check failed: %v\n", err)
			} else {
				if !printedSnapshot {
					printResult(currSnapshot)
					printedSnapshot = true
				} else {
					log.Println(snapshotStatus(currSnapshot, prevSnapshot))
				}
				prevSnapshot = currSnapshot
			}
		}
	}
}
