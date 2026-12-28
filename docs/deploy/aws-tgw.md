# AWS Transit Gateway

Deploy Alcatraz cells in an isolated AWS DMZ VPC connected to a trusted Main VPC through AWS
Transit Gateway (TGW).

## Prerequisites

- Two VPCs attached to the same Transit Gateway: a trusted Main VPC and a dedicated DMZ VPC with
  no other workloads.
- An Internet Gateway or NAT Gateway in the DMZ VPC for outbound overlay connectivity.
- Preventive stateful direction control on the path between VPCs. Scheduled reachability checks
  detect drift but do not enforce connection direction.

## 1. Configure routing and stateful firewall

```mermaid
flowchart TD
    Main["Trusted Main VPC"] --> TGW["AWS Transit Gateway"]
    TGW --> ANFW{"AWS Network Firewall (stateful one-way)"}
    ANFW --> DMZ["Isolated DMZ VPC (Cell Subnet)"]
    DMZ --> IGW["IGW / NAT Gateway"]
    IGW --> Overlay["Overlay Control Plane & Relays"]
    DMZ -. "Blocked: DMZ -> Main VPC" .-> ANFW
```

_AWS Network Firewall in the TGW inspection path allows only Main VPC CIDRs to initiate
connections into the DMZ VPC and drops any connection initiated from the DMZ toward the Main VPC._

1. **DMZ route table:** add only the return route to the Main VPC CIDR via the TGW and the
   default outbound internet route (`0.0.0.0/0`). Do not route other private CIDRs into the DMZ
   VPC.
2. **Off-host stateful direction control:**
   - **Preventive (recommended):** place AWS Network Firewall in the TGW inspection path with a
     stateful rule allowing only Main VPC CIDRs to initiate connections to DMZ VPC route ports.
   - **Supplemental monitoring:** configure a scheduled AWS Network Access Analyzer scope
     asserting zero reachable paths from the DMZ VPC to the Main VPC.
   - Do not use Network ACLs (NACLs) for direction control; NACLs are stateless and cannot
     distinguish new connections from reply traffic.
3. **Security groups (defense in depth):**
   - Main VPC security groups allow nothing inbound from the DMZ VPC CIDR.
   - Cell security groups allow inbound only on declared route ports from Main VPC CIDRs, plus
     `health.port` from the load balancer subnet.

## 2. Configure client IP preservation and egress

- **Direct TGW routing:** TGW preserves real client source IPs without PROXY protocol.
- **Behind an NLB or PrivateLink:** confirm client IP preservation on the target group. If client
  IPs are not preserved, configure `sources.proxyProtocol` with `version: v2` and
  `trustedProxies` set to the NLB subnet CIDR.
- **Metadata check:** start cells with `--require-egress-filter` so startup aborts if
  `169.254.169.254` responds.
- **Strict egress (optional):** direct peer-to-peer mode requires outbound UDP to public IPs.
  Blocking outbound UDP from the DMZ subnet forces Tailscale onto its HTTPS relay servers (DERP)
  over TCP `443`, enabling FQDN-based egress filtering. WireGuard peers have fixed endpoints that
  can be allowlisted by IP and UDP port.

## 3. Verify and roll back

1. **Canary probe:** from a shell inside the DMZ subnet, attempt to open a TCP connection to a
   known listener in the Main VPC. Expected result: connection refused or timed out. Abort if it
   succeeds.
2. **Metadata probe:** confirm `cell` starts cleanly with `--require-egress-filter` and that
   `curl -s --max-time 2 http://169.254.169.254/latest/meta-data/` fails from inside the cell
   pod or container.
3. **Rollback:** scale the cell Deployment to `0` (or stop the Compose service), then remove the
   TGW route or Network Firewall allow rule. For persistent cells, run `cell deregister` before
   deleting state storage.
