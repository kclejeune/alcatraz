/**
 * Single source of truth for the documentation pages published from `../docs/`.
 * Each entry maps a Markdown file in `docs/` to a site route, sidebar label,
 * page title, and meta description.
 */

export interface DocPage {
  /** Content entry id (also the route: `overview` -> `/overview/`). */
  readonly id: string;
  /** Sidebar label. */
  readonly label: string;
  /** Source path relative to the repository's `docs/` directory. */
  readonly source: string;
  /** Page H1 and `<title>`. */
  readonly title: string;
  /** Meta description (required by nimbus/description-required). */
  readonly description: string;
}

export interface DocSection {
  readonly label: string;
  readonly icon?: string;
  readonly collapsed?: boolean;
  readonly pages: readonly DocPage[];
}

export const DOC_SECTIONS: readonly DocSection[] = [
  {
    label: "Getting Started",
    icon: "ph:rocket-launch",
    pages: [
      {
        id: "overview",
        label: "Overview",
        source: "getting-started/overview.md",
        title: "Overview",
        description:
          "Single-direction userspace overlay proxy for Tailscale, Headscale, WireGuard, and NetBird.",
      },
      {
        id: "getting-started/quickstart",
        label: "Quickstart",
        source: "getting-started/quickstart.md",
        title: "Quickstart",
        description:
          "Build the cell binary, validate an alcatraz.kclj.io/v1alpha1 Cell manifest, and run a local userspace cell.",
      },
    ],
  },
  {
    label: "Reference",
    icon: "ph:book-open-text",
    pages: [
      {
        id: "reference/cli",
        label: "CLI Reference",
        source: "reference/cli.md",
        title: "CLI Reference",
        description:
          "Command-line flags, subcommands, and signal behavior for the cell and warden binaries.",
      },
      {
        id: "reference/schema",
        label: "Cell CRD and Schema",
        source: "reference/schema.md",
        title: "Cell CRD and Schema",
        description:
          "Field-by-field reference for the alcatraz.kclj.io/v1alpha1 Cell manifest and Kubernetes Custom Resource Definition (CRD).",
      },
      {
        id: "reference/drivers",
        label: "Overlay Drivers",
        source: "reference/drivers.md",
        title: "Overlay Drivers",
        description:
          "Configuration and isolation guarantees for Tailscale, Headscale, WireGuard, and NetBird userspace drivers.",
      },
      {
        id: "reference/protocols",
        label: "Protocols and Routing",
        source: "reference/protocols.md",
        title: "Protocols and Routing",
        description:
          "TCP, UDP, SNI-checked TLS passthrough, HTTP/HTTPS, QUIC/HTTP3, gRPC, and PROXY Protocol v2.",
      },
      {
        id: "reference/authentication",
        label: "Authentication",
        source: "reference/authentication.md",
        title: "Authentication",
        description:
          "Inbound auth modes (token, trustedHeader, JWT, mTLS, OIDC), upstream credential injection, and header scrubbing.",
      },
    ],
  },
  {
    label: "Deployment",
    icon: "ph:cloud-arrow-up",
    pages: [
      {
        id: "deploy/homelab-nixos",
        label: "NixOS (Homelab VLAN)",
        source: "deploy/homelab-nixos.md",
        title: "NixOS Deployment",
        description:
          "Deploy Alcatraz cells on a NixOS DMZ host using the flake module, DynamicUser, and alcatraz.slice nftables.",
      },
      {
        id: "deploy/compose",
        label: "Docker Compose",
        source: "deploy/compose.md",
        title: "Docker Compose Deployment",
        description:
          "Run hardened Alcatraz cell containers with per-cell bridges, cap_drop ALL, and the alcatraz-docker nftables table.",
      },
      {
        id: "deploy/kubernetes",
        label: "Kubernetes",
        source: "deploy/kubernetes.md",
        title: "Kubernetes Deployment",
        description:
          "Install the cells.alcatraz.kclj.io CRD, ValidatingAdmissionPolicy, and warden controller on Kubernetes.",
      },
      {
        id: "deploy/aws-tgw",
        label: "AWS Transit Gateway",
        source: "deploy/aws-tgw.md",
        title: "AWS Transit Gateway",
        description:
          "Deploy Alcatraz in an isolated AWS DMZ VPC behind Transit Gateway and AWS Network Firewall.",
      },
      {
        id: "deploy/reverse-proxies",
        label: "Reverse Proxies",
        source: "deploy/reverse-proxies.md",
        title: "Reverse Proxy Integration",
        description:
          "Pair Alcatraz cells with Caddy, Traefik, nginx, or Kubernetes Gateway API over mTLS, trustedHeader, and PROXY v2.",
      },
    ],
  },
  {
    label: "Operations",
    icon: "ph:gear-six",
    pages: [
      {
        id: "operations/lifecycle",
        label: "Lifecycle and State",
        source: "operations/lifecycle.md",
        title: "Lifecycle and State",
        description:
          "Ephemeral vs. persistent cells, shutdown vs. overlay deregistration, TTL renewal, and live TLS reload.",
      },
      {
        id: "operations/observability",
        label: "Observability",
        source: "operations/observability.md",
        title: "Observability",
        description:
          "Structured JSON audit logs, dedicated Prometheus /metrics listener, and OpenTelemetry OTLP tracing.",
      },
      {
        id: "operations/admin-ui",
        label: "Admin UI",
        source: "operations/admin-ui.md",
        title: "Admin UI",
        description:
          "Opt-in embedded Admin UI with topology graph, permission-bounded live route toggles, and audit log viewer.",
      },
    ],
  },
  {
    label: "Architecture and Security",
    icon: "ph:shield-check",
    pages: [
      {
        id: "security/architecture",
        label: "System Architecture",
        source: "security/architecture.md",
        title: "System Architecture",
        description:
          "Internal design of the cell data plane, warden Kubernetes controller, and four-layer isolation model.",
      },
      {
        id: "security/networking",
        label: "Networking Architecture",
        source: "security/networking.md",
        title: "Networking Architecture",
        description:
          "Traffic flows for dialer and overlay-listener cells, shared-port host/path and SNI routing, driver netstack isolation, and DMZ boundaries.",
      },
      {
        id: "security/threat-model",
        label: "Threat Model",
        source: "THREAT-MODEL.md",
        title: "Threat Model",
        description:
          "Trust boundaries, attack vectors, implemented security controls, and residual risks.",
      },
      {
        id: "security/netbird-embed",
        label: "NetBird Embedded Client",
        source: "spikes/netbird-embed.md",
        title: "NetBird Embedded Client",
        description:
          "Technical evaluation of github.com/netbirdio/netbird/client/embed for userspace netstack and inbound blocking.",
      },
    ],
  },
];

export const ALL_PAGES: readonly DocPage[] = DOC_SECTIONS.flatMap((s) => s.pages);

export function sidebarItems() {
  return DOC_SECTIONS.map((section) => ({
    label: section.label,
    ...(section.icon ? { icon: section.icon } : {}),
    ...(section.collapsed !== undefined ? { collapsed: section.collapsed } : {}),
    items: section.pages.map((p) => p.id),
  }));
}
