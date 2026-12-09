# AWS Deployment Guide (Transit Gateway + Isolated DMZ VPC)

This guide maps Alcatraz's four-property environment contract to AWS with Transit Gateway (TGW).

## Topology

- **Main VPC:** Trusted workloads (consumers) and optional forward-auth proxy.
- **DMZ VPC:** Isolated segment hosting Alcatraz cells (EKS node pool or EC2/Compose hosts)
  with an Internet Gateway / NAT Gateway for outbound overlay traffic.
- **Transit Gateway:** Routes between Main VPC and DMZ VPC while preserving real source IPs.

## Enforcing the environment contract

1. **One-way reachability (off-host, stateful):**
   - **Preventive (recommended):** AWS Network Firewall at the TGW with a stateful rule allowing
     only Main VPC CIDRs to initiate connections to DMZ VPC route ports.
   - **Detective (alternative):** Scheduled AWS Network Access Analyzer scope asserting zero
     reachable paths from DMZ VPC to Main VPC.
   - Do **not** rely on NACLs for direction control (NACLs are stateless and cannot distinguish
     new connections from return traffic).
2. **Security groups (defense in depth):**
   - Main VPC security groups allow nothing inbound from the DMZ VPC CIDR.
   - Cell security groups allow inbound only on declared route ports from Main VPC CIDRs, and
     allow `health.port` from the load balancer subnet.
3. **Client IP preservation & PROXY v2:**
   - TGW preserves real source IPs directly.
   - Behind an NLB or PrivateLink, confirm client IP preservation or configure
     `sources.proxyProtocol: { version: v2, trustedProxies: [<nlb-subnet-cidr>] }`.
4. **Egress tradeoffs:**
   - Direct peer-to-peer mode requires outbound UDP to arbitrary public IPs (block private/CGNAT/
     metadata CIDRs).
   - For strict environments, block outbound UDP from the DMZ subnet so Tailscale falls back to
     DERP relays over TCP 443 and filter outbound TCP 443 with an FQDN-capable firewall or egress
     proxy. WireGuard has a fixed peer endpoint and can be IP/port allowlisted directly.
   - Run cells with `--require-egress-filter` so startup fails if `169.254.169.254` is reachable.
