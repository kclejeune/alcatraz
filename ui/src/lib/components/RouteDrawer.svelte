<script lang="ts">
  import type { AuditEvent, RouteSummary } from "../api";
  import { auditLabel, auditOk, formatBytes } from "../util";
  import Drawer from "./Drawer.svelte";
  import RouteOverrides from "./RouteOverrides.svelte";
  import RouteSwitch from "./RouteSwitch.svelte";

  interface Props {
    route: RouteSummary | null;
    events: AuditEvent[];
    canToggle: boolean;
    canManageRoutes: boolean;
    onclose: () => void;
    pending: boolean;
    onreset: (name: string) => void;
    ontoggle: (name: string) => void;
    onedit: (route: RouteSummary) => void;
    ondelete: (name: string) => void;
  }

  let {
    route,
    events,
    canToggle,
    canManageRoutes,
    onclose,
    ontoggle,
    onreset,
    pending,
    onedit,
    ondelete,
  }: Props = $props();

  // Newest 8 events for this route, scanning backwards instead of copying the whole log.
  let routeEvents = $derived.by(() => {
    const out: AuditEvent[] = [];
    if (!route) return out;
    for (let i = events.length - 1; i >= 0 && out.length < 8; i--) {
      if (events[i].route === route.name) out.push(events[i]);
    }
    return out;
  });
</script>

{#snippet stat(label: string, value: string, valueClass = "")}
  <div class="bg-white px-3.5 py-3 dark:bg-zinc-900">
    <dt class="text-[11px] text-slate-500 dark:text-zinc-400">{label}</dt>
    <dd class="mt-1 font-mono {valueClass}">{value}</dd>
  </div>
{/snippet}

{#snippet chips(values: string[], tone = "chip-neutral")}
  <div class="flex flex-wrap gap-1.5">
    {#each values as v}
      <span class="chip {tone}">{v}</span>
    {/each}
  </div>
{/snippet}

{#if route}
  {@const canEdit = route.canEdit ?? canManageRoutes}
  {@const canDelete = route.canDelete ?? canManageRoutes}
  {@const vhosts = route.hosts?.length ? route.hosts : undefined}
  <Drawer label="Route {route.name} details" backdropLabel="Close route inspector" {onclose}>
    {#snippet header()}
      <div class="flex items-center gap-2">
        <h3 class="truncate font-mono text-base leading-6 font-semibold">{route.name}</h3>
        <span class="chip chip-neutral rounded-full">{route.source}</span>
      </div>
      <p
        class="mt-0.5 truncate font-mono text-xs text-slate-500 dark:text-zinc-400"
        title="{route.protocol}:{route.port} → {route.upstream}"
      >
        {route.protocol}:{route.port} → {route.upstream}
      </p>
    {/snippet}

    <!-- Enable toggle -->
    <div
      class="flex items-center justify-between gap-4 rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 dark:border-zinc-800 dark:bg-zinc-950/60"
    >
      <div>
        <div class="text-sm font-medium">{route.enabled ? "Enabled" : "Disabled"}</div>
        <div class="text-xs text-slate-500 dark:text-zinc-400">
          {route.enabled ? "Accepting traffic" : "Paused — new connections are refused"}
        </div>
      </div>
      <RouteSwitch
        checked={route.enabled}
        disabled={pending || !(route.canToggle ?? canToggle)}
        label="Toggle route {route.name}"
        ontoggle={() => ontoggle(route.name)}
      />
    </div>

    <RouteOverrides {route} {onreset} {pending} />

    <!-- Configuration -->
    <section class="space-y-3">
      <h4 class="section-label">Configuration</h4>
      <dl
        class="grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-slate-200 bg-slate-200 dark:border-zinc-800 dark:bg-zinc-800"
      >
        {@render stat("Protocol", route.protocol, "text-[13px] font-semibold")}
        {@render stat("Inbound auth", route.authMode || "none", "text-[13px] font-semibold")}
        {@render stat("Listen port", `:${route.port}`, "text-[13px] font-semibold tabular-nums")}
        {@render stat(
          "TLS",
          route.acme
            ? "ACME (certmagic)"
            : route.tls
              ? `TLS ${route.tlsMinVersion || "1.2"}+`
              : "Plain / passthrough",
          "truncate text-[13px] font-semibold",
        )}
      </dl>

      {#if
        route.rateLimit || route.forwardIdentity || route.crowdsec || route.reachable !== undefined
      }
        <div class="flex flex-wrap gap-1.5">
          {#if route.reachable === true}
            <span class="chip chip-emerald">Upstream reachable</span>
          {:else if route.reachable === false}
            <span class="chip chip-red" title={route.probeError || "Upstream probe failed"}>
              Upstream unreachable
            </span>
          {/if}
          {#if route.crowdsec}
            <span class="chip chip-sky">CrowdSec LAPI</span>
          {/if}
          {#if route.rateLimit}
            <span class="chip chip-amber">Rate limit {route.rateLimit}</span>
          {/if}
          {#if route.forwardIdentity}
            <span class="chip chip-indigo">Forwards X-Alcatraz-User</span>
          {/if}
        </div>
      {/if}
      {#if route.reachable === false && route.probeError}
        <div
          class="rounded-lg border border-red-200 bg-red-50/70 px-3 py-2 font-mono text-[11px] break-all text-red-700 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-300"
        >
          Probe error: {route.probeError}
        </div>
      {/if}
    </section>

    <!-- Live traffic counters -->
    {#if route.stats}
      {@const counter = "text-lg leading-6 font-semibold whitespace-nowrap tabular-nums"}
      <section class="space-y-3">
        <h4 class="section-label">Traffic</h4>
        <dl
          class="grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-slate-200 bg-slate-200 dark:border-zinc-800 dark:bg-zinc-800"
        >
          {@render stat("Requests", route.stats.totalConns.toLocaleString(), counter)}
          {@render stat(
            "Errors",
            route.stats.errors.toLocaleString(),
            `${counter} ${route.stats.errors > 0 ? "text-red-600 dark:text-red-400" : ""}`,
          )}
          {@render stat("Inbound", formatBytes(route.stats.bytesIn), counter)}
          {@render stat("Outbound", formatBytes(route.stats.bytesOut), counter)}
        </dl>
      </section>
    {/if}

    <!-- TLS certificate -->
    {#if route.tlsCert}
      <section class="space-y-3">
        <h4 class="section-label">TLS certificate</h4>
        <div class="rounded-xl border border-slate-200 px-3.5 py-3 dark:border-zinc-800">
          <dl
            class="grid grid-cols-[4.5rem_minmax(0,1fr)] items-baseline gap-x-3 gap-y-1.5 text-xs"
          >
            {#if route.tlsCert.subject}
              <dt class="text-slate-500 dark:text-zinc-400">Subject</dt>
              <dd class="truncate font-mono text-[11px] leading-4">{route.tlsCert.subject}</dd>
            {/if}
            {#if route.tlsCert.issuer}
              <dt class="text-slate-500 dark:text-zinc-400">Issuer</dt>
              <dd class="truncate font-mono text-[11px] leading-4">{route.tlsCert.issuer}</dd>
            {/if}
            <dt class="text-slate-500 dark:text-zinc-400">Expires</dt>
            <dd class="font-mono text-[11px] leading-4 tabular-nums">
              {new Date(route.tlsCert.notAfter).toLocaleString()}
            </dd>
          </dl>
          {#if route.tlsCert.dnsNames?.length}
            <div class="mt-3 border-t border-slate-200 pt-3 dark:border-zinc-800">
              {@render chips(route.tlsCert.dnsNames)}
            </div>
          {/if}
        </div>
      </section>
    {/if}

    <!-- Matching rules -->
    {#if route.paths?.length}
      <section class="space-y-2">
        <h4 class="section-label">
          Path prefixes{#if route.stripPathPrefix}
            <span class="ml-1.5 font-normal tracking-normal normal-case">(stripped upstream)</span>
          {/if}
        </h4>
        {@render chips(route.paths)}
      </section>
    {/if}

    <section class="space-y-2">
      <h4 class="section-label">Allowed source CIDRs</h4>
      {#if route.sourceCidrs?.length}
        {@render chips(route.sourceCidrs)}
      {:else}
        <div class="text-xs text-slate-500 dark:text-zinc-400">Cell default policy</div>
      {/if}
    </section>

    {#if vhosts || route.sni?.length}
      <section class="space-y-2">
        <h4 class="section-label">{vhosts ? "Virtual hosts" : "Allowed SNI"}</h4>
        {@render chips(vhosts ?? route.sni ?? [], "chip-sky")}
      </section>
    {/if}

    <!-- Route-scoped recent audit -->
    <section class="space-y-3">
      <h4 class="section-label">
        Recent traffic
        <span class="ml-1 font-normal text-slate-400 dark:text-zinc-500">{routeEvents.length}</span>
      </h4>
      {#if routeEvents.length > 0}
        <ul
          class="divide-y divide-slate-200 overflow-hidden rounded-xl border border-slate-200 dark:divide-zinc-800 dark:border-zinc-800"
        >
          {#each routeEvents as ev}
            <li class="px-3.5 py-2.5">
              <div class="flex items-center justify-between gap-3">
                <span class="truncate font-mono text-xs font-medium">
                  {ev.action ? auditLabel(ev) : ev.source}
                </span>
                <span class="chip {auditOk(ev) ? 'chip-emerald' : 'chip-red'}">
                  {ev.status || ev.closeReason || "ok"}
                </span>
              </div>
              <div
                class="mt-1 flex items-center justify-between gap-3 text-[11px] text-slate-500 dark:text-zinc-400"
              >
                <span class="truncate">{ev.identity || "anonymous"}</span>
                <span class="shrink-0 font-mono whitespace-nowrap tabular-nums">
                  {formatBytes(ev.bytesIn)} in / {formatBytes(ev.bytesOut)} out
                </span>
              </div>
            </li>
          {/each}
        </ul>
      {:else}
        <p
          class="rounded-xl border border-dashed border-slate-300 px-3.5 py-4 text-center text-xs text-slate-500 dark:border-zinc-700 dark:text-zinc-400"
        >
          No recent audit events for this route.
        </p>
      {/if}
    </section>

    {#snippet footer()}
      {#if route.source === "ui" && (canEdit || canDelete)}
        <div
          class="flex shrink-0 gap-2 border-t border-slate-200 bg-slate-50/70 px-5 py-3.5 dark:border-zinc-800 dark:bg-zinc-950/40"
        >
          {#if canEdit}
            <button
              type="button"
              onclick={() => onedit(route)}
              class="btn btn-lg btn-secondary flex-1"
            >
              Edit route
            </button>
          {/if}
          {#if canDelete}
            <button
              type="button"
              onclick={() => ondelete(route.name)}
              class="btn btn-lg flex-1 border border-red-300 bg-white text-red-700 shadow-xs hover:bg-red-50 dark:border-red-900 dark:bg-zinc-900 dark:text-red-400 dark:hover:bg-red-950/60"
            >
              Delete route
            </button>
          {/if}
        </div>
      {/if}
    {/snippet}
  </Drawer>
{/if}
