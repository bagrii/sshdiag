# sshdiag - OpenStack SSH Diagnostics

`sshdiag` is a Go command-line tool that investigates SSH connectivity to an
OpenStack instance. Given a client IP and a destination IP, it finds the server,
reads its status, checks the port's security groups, and tries a TCP connection
to port 22. For a floating IP, it also shows the mapped fixed IP, router, and
external network.
It makes no OpenStack infrastructure changes.

## What problem does it solve?

A failed SSH connection does not tell you whether security groups reject the
client, the destination has no listening service, or the network path is failing.
`sshdiag` provides two pieces of evidence:

- **Security-group permission:** whether the evaluated rules permit SSH from
  the supplied source IP.
- **TCP connectivity:** whether the machine running `sshdiag` can open a TCP
  connection to the destination on port 22.

These are separate checks. `--src` is used for security group evaluation only.
It does not bind the TCP probe to that address. A successful probe confirms a
TCP connection, not the SSH protocol, authentication, or access from `--src`.

## Requirements and build

- Go matching the version declared in `go.mod` (currently `1.27.4`) or a compatible
  newer toolchain.
- OpenStack credentials in `OS_*` environment variables.
- Access to the OpenStack Compute API to read the server's status.
- API access to the relevant ports, floating IPs, security groups, and referenced
  address groups. For floating IPs, access to the router and external network
  is also required.
- Network access from the machine running the tool to the destination for a
  meaningful TCP probe.

From the project directory:

```bash
go build -o sshdiag .
```

The build downloads the Gophercloud dependency when it is not already cached.
The OpenStack CLI is not required to run `sshdiag`.

Load your project's OpenStack RC file before running a diagnostic:

```bash
source /path/to/project-openrc.sh
```

Authentication uses Gophercloud's environment-based authentication. Follow your
cloud's RC-file instructions for providing credentials.

## Usage

```bash
./sshdiag --src CLIENT_IP --dst DESTINATION_IP
./sshdiag --src CLIENT_IP --dst DESTINATION_IP --watch 5
./sshdiag --help
```

| Argument | Meaning |
| --- | --- |
| `--src` | Required IPv4 or IPv6 client address as seen by the destination's security group. Used only for rule evaluation. |
| `--dst` | Required destination fixed or floating IP address. Also used as the TCP probe destination. |
| `--watch` | Optional integer interval in seconds. Use `--watch 5` to repeat every five seconds. Omit it or use `0` to run once. |

In watch mode, the tool prints the first report, then logs later checks and
changes. Press Ctrl-C to stop. Failed checks are logged and retried on the next
interval.

Use literal IP addresses, without CIDR suffixes.

The tool first looks for a floating-IP mapping. If none exists, it looks up ports
by fixed IP. If multiple ports have the same fixed IP, the tool returns an error because it cannot tell which port to use.

For a floating IP, the tool reads its router and external network. If either
lookup fails, it reports `UNKNOWN` and does not run the TCP probe. For a fixed
IP, these lookups are skipped and the extra fields are not printed.

The port must belong to a server. The tool stops with an error if the port
belongs to something else, such as a router, or if it cannot read the server's
status. It reports `UNKNOWN` and does not run the TCP probe in these cases.

Authentication, API operations, and the TCP probe each have a 30-second timeout
(`OperationTimeout`).

## Input/output examples

The outputs below are illustrative and follow the current output format. Port
IDs and network addresses are examples; actual outcomes depend on your cloud,
the attached rules, and the machine running the probe.

### IPv4: rules permit SSH and TCP connects

Assume the destination port has a stateful IPv4 ingress rule permitting TCP/22
from `192.0.2.10/32`, and the local machine can reach its floating IP:

```bash
./sshdiag --src 192.0.2.10 --dst 203.0.113.20
```

```text
SSH diagnostic result: CONNECTED
Source for security group evaluation: 192.0.2.10
Destination: 203.0.113.20 (floating IP) (TCP port 22)
Fixed IP: 10.0.0.5
Router: lab-router (admin UP)
External network: public
Network port: 11111111-1111-4111-8111-111111111111
Server status: ACTIVE
Security groups: ALLOWED for --src. TCP port 22 accepted a connection; SSH protocol and authentication were not tested.
The TCP probe uses this machine's routing and is not bound to --src; its result does not verify connectivity from --src.
```

### IPv4: rules permit SSH but the connection is refused

The same permission can coexist with a refused probe, for example when no
service is listening on port 22. Refusal alone does not establish its cause.

```bash
./sshdiag --src 192.0.2.10 --dst 203.0.113.20
```

```text
SSH diagnostic result: REFUSED
Source for security group evaluation: 192.0.2.10
Destination: 203.0.113.20 (floating IP) (TCP port 22)
Fixed IP: 10.0.0.5
Router: lab-router (admin UP)
External network: public
Network port: 11111111-1111-4111-8111-111111111111
Server status: ACTIVE
Security groups: ALLOWED for --src. The TCP connection was refused.
The TCP probe uses this machine's routing and is not bound to --src; its result does not verify connectivity from --src.
```

### IPv4: rules block the supplied source and the probe times out

Assume `192.0.2.11` is outside all permitting ingress rules and the local probe
also receives no response before its deadline:

```bash
./sshdiag --src 192.0.2.11 --dst 203.0.113.20
```

```text
SSH diagnostic result: TIMEOUT
Source for security group evaluation: 192.0.2.11
Destination: 203.0.113.20 (floating IP) (TCP port 22)
Fixed IP: 10.0.0.5
Router: lab-router (admin UP)
External network: public
Network port: 11111111-1111-4111-8111-111111111111
Server status: ACTIVE
Security groups: BLOCKED for --src. The TCP connection attempt timed out; the cause is unknown.
The TCP probe uses this machine's routing and is not bound to --src; its result does not verify connectivity from --src.
```

The timeout does not prove that the security group dropped the probe. The probe
may use a different source address or encounter another network problem.

### IPv6: matching IPv6 ingress rule

Assume a stateful IPv6 rule permits TCP/22 from `2001:db8:1::10/128` to the
destination's fixed IP, and the local machine has working IPv6 connectivity:

```bash
./sshdiag --src 2001:db8:1::10 --dst 2001:db8:2::20
```

```text
SSH diagnostic result: CONNECTED
Source for security group evaluation: 2001:db8:1::10
Destination: 2001:db8:2::20 (TCP port 22)
Network port: 22222222-2222-4222-8222-222222222222
Server status: ACTIVE
Security groups: ALLOWED for --src. TCP port 22 accepted a connection; SSH protocol and authentication were not tested.
The TCP probe uses this machine's routing and is not bound to --src; its result does not verify connectivity from --src.
```

Pass IPv6 addresses without brackets. Rules of the other IP family do not match.

### A blocked source can coexist with a successful probe

If the supplied source is blocked but the local machine uses a different,
permitted source address, output can legitimately contain:

```text
SSH diagnostic result: CONNECTED
Source for security group evaluation: 192.0.2.11
Destination: 203.0.113.20 (floating IP) (TCP port 22)
Fixed IP: 10.0.0.5
Router: lab-router (admin UP)
External network: public
Network port: 11111111-1111-4111-8111-111111111111
Server status: ACTIVE
Security groups: BLOCKED for --src. TCP port 22 accepted a connection; SSH protocol and authentication were not tested.
The TCP probe uses this machine's routing and is not bound to --src; its result does not verify connectivity from --src.
```

This does not establish connectivity from `192.0.2.11` or invalidate that source's
security-group evaluation.

### Ambiguous destination fixed IP

Two isolated networks can both contain a port with fixed IP `10.0.0.5`. If your OpenStack account can access both ports, the tool cannot tell which one to use:

```bash
./sshdiag --src 192.0.2.10 --dst 10.0.0.5
```

Error on standard error:

```text
Failed to find port: multiple ports match IP: 10.0.0.5 (port IDs: [11111111-1111-4111-8111-111111111111 22222222-2222-4222-8222-222222222222])
```

Report on standard output:

```text
SSH diagnostic result: UNKNOWN
Source for security group evaluation: 192.0.2.10
Destination: 10.0.0.5 (TCP port 22)
Network port: unknown
Server status: unknown
The security group rules could not be fully evaluated. TCP probe was not run.
```

The process exits with status 1. Use a uniquely mapped floating IP or credentials
that unambiguously identify the target; the CLI currently has no network-ID or
port-ID selector.

## Interpreting results

The top-level diagnostic result describes the TCP probe when it runs. The
`Security groups:` sentence separately reports `ALLOWED` or `BLOCKED` for
`--src`. The probe is attempted even when the completed rule evaluation says
`BLOCKED`.

`Server status:` shows the status returned by OpenStack, such as `ACTIVE` or
`SHUTOFF`. The tool still runs the TCP probe after reading a status other than
`ACTIVE`. An `ACTIVE` server does not guarantee that SSH is running or reachable.

For floating-IP destinations, the report also includes:

| Field | Meaning |
| --- | --- |
| `Fixed IP` | The server address mapped to the floating IP. |
| `Router` | The router's name and whether it is enabled (`admin UP`) or disabled (`admin DOWN`). |
| `External network` | The name of the network that provides the floating IP. |

`admin UP` is a setting, not proof that the router or the network path works.
These fields describe the floating-IP mapping; the TCP probe still connects to
the destination passed in `--dst`.

| Diagnostic result | Meaning |
| --- | --- |
| `CONNECTED` | TCP/22 accepted a connection; no SSH handshake or authentication was tested. |
| `REFUSED` | The connection attempt received an explicit refusal. |
| `TIMEOUT` | The attempt exceeded its deadline; the cause is unknown. |
| `CANCELED` | The connection attempt was canceled. |
| `NETWORK_UNREACHABLE` | The probe reported the network unreachable. |
| `HOST_UNREACHABLE` | The probe reported the host unreachable. |
| `ERROR` | Another connection error occurred; details are included when available. |
| `UNKNOWN` | Evaluation failed before the probe, or an unrecognized probe status was returned. |

Operational errors are printed to standard error. The final report is printed
to standard output. If authentication, destination lookup, router or network
lookup, the server check, or rule evaluation fails, the tool prints `UNKNOWN`
and does not run the probe.

### Exit codes

| Code | Current behavior |
| --- | --- |
| `0` | A completed diagnostic, including negative probe outcomes such as `REFUSED` or `TIMEOUT`; also `--help`. |
| `1` | Authentication, API access, destination lookup, the server check, or security-group evaluation failed before the probe. |
| `2` | Invalid or missing command-line arguments. |

Do not treat exit code 0 as proof that SSH is reachable. Inspect the report.

## Rule evaluation and limits

- Security-group permissions are combined across groups attached to the
  destination port.
- Stateful groups need matching ingress permission for TCP/22; return traffic
  does not require an explicit egress rule.
- Stateless groups need matching ingress permission and an egress rule covering
  all assumed client source ports, `1024–65535`. One egress rule must cover that
  whole range. The tool does not combine smaller port ranges, so it may report `BLOCKED` even if several rules together allow the full range.
- Rules can restrict remote addresses using a CIDR, security-group membership,
  or an address group. A remote-group reference is checked against matching
  ports' fixed IPs, rather than the referenced group's rules.
- Address-group entries are parsed as CIDRs. Unparseable entries produce an
  evaluation error if no valid entry in that address group matches.
- If an attached security group cannot be found, the tool reports UNKNOWN unless other groups allow SSH. The tool can only check groups your OpenStack account can access.
- The tool reports the server's status and, for floating IPs, the router's admin
  setting and external network name. It does not check guest firewalls, SSH
  configuration, router routes, or local routes. The TCP probe observes the
  local machine's connection outcome without diagnosing its underlying cause.
- The tool does not check whether port security is disabled or whether an IP is listed in a port's allowed address pairs. Results may be inaccurate in these cases.

## Tests

```bash
go test ./...
```

Tests cover security-group combinations, IPv4/IPv6 matching, source CIDRs,
protocols, port ranges, stateless return traffic, missing groups, remote lookups,
and the combined result messages. Remote lookup tests use local fake HTTP
servers; they require loopback access but no OpenStack credentials.
