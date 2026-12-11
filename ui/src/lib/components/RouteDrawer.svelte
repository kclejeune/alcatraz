<script lang="ts">
  import type { AuditEvent, RouteSummary } from '$lib/api';
  import RouteSwitch from './RouteSwitch.svelte';

  interface Props {
    route: RouteSummary | null;
    events: AuditEvent[];
    canToggle: boolean;
    canManageRoutes: boolean;
    onclose: () => void;
    ontoggle: (name: string) => void;
    onedit: (route: RouteSummary) => void;
    ondelete: (name: string) => void;
  }

  let { route, events, canToggle, canManageRoutes, onclose, ontoggle, onedit, ondelete }: Props = $props();

  function formatBytes(n: number): string {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  }

  function ok(ev: AuditEvent): boolean {
    return ev.closeReason === 'ok' || ev.closeReason === 'closed';
  }

  let routeEvents = $derived.by(() => {
    if (!route) return [];
    return [...events].reverse().filter((e) => e.route === route.name).slice(0, 8);
  });

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape' && route) {
      onclose();
    }
  }
</script>

<svelte:window onkeydown={handleKeydown} />

{#if route}
  <div class="fixed inset-0 z-40 flex justify-end" role="dialog" aria-modal="true" aria-label="Route {route.name} details">
    <!-- Backdrop -->
    <button
      type="button"
      aria-label="Close route inspector"
      onclick={onclose}
      class="fixed inset-0 bg-slate-950/40 backdrop-blur-[1px] dark:bg-black/60"
    ></button>

    <!-- Slide-over panel -->
    <aside class="relative z-10 flex h-full w-full max-w-md flex-col border-l border-slate-200 bg-white shadow-2xl dark:border-zinc-800 dark:bg-zinc-900">
      <div class="flex shrink-0 items-start justify-between gap-3 border-b border-slate-200 px-5 py-4 dark:border-zinc-800">
        <div class="min-w-0">
          <div class="flex items-center gap-2">
            <h3 class="truncate font-mono text-base leading-6 font-semibold">{route.name}</h3>
            <span class="chip chip-neutral rounded-full">{route.source}</span>
          </div>
          <p class="mt-0.5 truncate font-mono text-xs text-slate-500 dark:text-zinc-400" title="{route.protocol}:{route.port} → {route.upstream}">
            {route.protocol}:{route.port} → {route.upstream}
          </p>
        </div>
        <button type="button" onclick={onclose} aria-label="Close" class="btn-icon -mr-1.5">
          <svg class="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M18 6L6 18M6 6l12 12" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
        </button>
      </div>

      <div class="flex-1 space-y-6 overflow-y-auto px-5 py-5">
        <!-- Enable toggle -->
        <div class="flex items-center justify-between gap-4 rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 dark:border-zinc-800 dark:bg-zinc-950/60">
          <div>
            <div class="text-sm font-medium">{route.enabled ? 'Enabled' : 'Disabled'}</div>
            <div class="text-xs text-slate-500 dark:text-zinc-400">
              {route.enabled ? 'Accepting traffic' : 'Paused — new connections are refused'}
            </div>
          </div>
          <RouteSwitch
            checked={route.enabled}
            disabled={!(route.canToggle ?? canToggle)}
            label="Toggle route {route.name}"
            ontoggle={() => ontoggle(route.name)}
          />
        </div>

        <!-- Configuration -->
        <section class="space-y-3">
          <h4 class="section-label">Configuration</h4>
          <dl class="grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-slate-200 bg-slate-200 dark:border-zinc-800 dark:bg-zinc-800">
            <div class="bg-white px-3.5 py-3 dark:bg-zinc-900">
              <dt class="text-[11px] text-slate-500 dark:text-zinc-400">Protocol</dt>
              <dd class="mt-1 font-mono text-[13px] font-semibold">{route.protocol}</dd>
            </div>
            <div class="bg-white px-3.5 py-3 dark:bg-zinc-900">
              <dt class="text-[11px] text-slate-500 dark:text-zinc-400">Inbound auth</dt>
              <dd class="mt-1 font-mono text-[13px] font-semibold">{route.authMode || 'none'}</dd>
            </div>
            <div class="bg-white px-3.5 py-3 dark:bg-zinc-900">
              <dt class="text-[11px] text-slate-500 dark:text-zinc-400">Listen port</dt>
              <dd class="mt-1 font-mono text-[13px] font-semibold tabular-nums">:{route.port}</dd>
            </div>
            <div class="bg-white px-3.5 py-3 dark:bg-zinc-900">
              <dt class="text-[11px] text-slate-500 dark:text-zinc-400">TLS</dt>
              <dd class="mt-1 truncate font-mono text-[13px] font-semibold">
                {route.acme ? 'ACME (certmagic)' : route.tls ? `TLS ${route.tlsMinVersion || '1.2'}+` : 'Plain / passthrough'}
              </dd>
            </div>
          </dl>

          {#if route.rateLimit || route.forwardIdentity || route.crowdsec || route.reachable !== undefined}
            <div class="flex flex-wrap gap-1.5">
              {#if route.reachable === true}
                <span class="chip chip-emerald">Upstream reachable</span>
              {:else if route.reachable === false}
                <span class="chip chip-red" title={route.probeError || 'Upstream probe failed'}>Upstream unreachable</span>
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
            <div class="rounded-lg border border-red-200 bg-red-50/70 px-3 py-2 font-mono text-[11px] break-all text-red-700 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-300">
              Probe error: {route.probeError}
            </div>
          {/if}
        </section>

        <!-- Live traffic counters -->
        {#if route.stats}
          <section class="space-y-3">
            <h4 class="section-label">Traffic</h4>
            <dl class="grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-slate-200 bg-slate-200 dark:border-zinc-800 dark:bg-zinc-800">
              <div class="bg-white px-3.5 py-3 dark:bg-zinc-900">
                <dt class="text-[11px] text-slate-500 dark:text-zinc-400">Requests</dt>
                <dd class="mt-1 font-mono text-lg leading-6 font-semibold whitespace-nowrap tabular-nums">
                  {route.stats.totalConns.toLocaleString()}
                </dd>
              </div>
              <div class="bg-white px-3.5 py-3 dark:bg-zinc-900">
                <dt class="text-[11px] text-slate-500 dark:text-zinc-400">Errors</dt>
                <dd class="mt-1 font-mono text-lg leading-6 font-semibold whitespace-nowrap tabular-nums {route.stats.errors > 0 ? 'text-red-600 dark:text-red-400' : ''}">
                  {route.stats.errors.toLocaleString()}
                </dd>
              </div>
              <div class="bg-white px-3.5 py-3 dark:bg-zinc-900">
                <dt class="text-[11px] text-slate-500 dark:text-zinc-400">Inbound</dt>
                <dd class="mt-1 font-mono text-lg leading-6 font-semibold whitespace-nowrap tabular-nums">
                  {formatBytes(route.stats.bytesIn)}
                </dd>
              </div>
              <div class="bg-white px-3.5 py-3 dark:bg-zinc-900">
                <dt class="text-[11px] text-slate-500 dark:text-zinc-400">Outbound</dt>
                <dd class="mt-1 font-mono text-lg leading-6 font-semibold whitespace-nowrap tabular-nums">
                  {formatBytes(route.stats.bytesOut)}
                </dd>
              </div>
            </dl>
          </section>
        {/if}

        <!-- TLS certificate -->
        {#if route.tlsCert}
          <section class="space-y-3">
            <h4 class="section-label">TLS certificate</h4>
            <div class="rounded-xl border border-slate-200 px-3.5 py-3 dark:border-zinc-800">
              <dl class="grid grid-cols-[4.5rem_minmax(0,1fr)] items-baseline gap-x-3 gap-y-1.5 text-xs">
                {#if route.tlsCert.subject}
                  <dt class="text-slate-500 dark:text-zinc-400">Subject</dt>
                  <dd class="truncate font-mono text-[11px] leading-4">{route.tlsCert.subject}</dd>
                {/if}
                {#if route.tlsCert.issuer}
                  <dt class="text-slate-500 dark:text-zinc-400">Issuer</dt>
                  <dd class="truncate font-mono text-[11px] leading-4">{route.tlsCert.issuer}</dd>
                {/if}
                <dt class="text-slate-500 dark:text-zinc-400">Expires</dt>
                <dd class="font-mono text-[11px] leading-4 tabular-nums">{new Date(route.tlsCert.notAfter).toLocaleString()}</dd>
              </dl>
              {#if route.tlsCert.dnsNames && route.tlsCert.dnsNames.length > 0}
                <div class="mt-3 flex flex-wrap gap-1.5 border-t border-slate-200 pt-3 dark:border-zinc-800">
                  {#each route.tlsCert.dnsNames as san (san)}
                    <span class="chip chip-neutral">{san}</span>
                  {/each}
                </div>
              {/if}
            </div>
          </section>
        {/if}

        <!-- Matching rules -->
        {#if route.paths && route.paths.length > 0}
          <section class="space-y-2">
            <h4 class="section-label">
              Path prefixes{#if route.stripPathPrefix}<span class="ml-1.5 font-normal tracking-normal normal-case">(stripped upstream)</span>{/if}
            </h4>
            <div class="flex flex-wrap gap-1.5">
              {#each route.paths as p (p)}
                <span class="chip chip-neutral">{p}</span>
              {/each}
            </div>
          </section>
        {/if}

        <section class="space-y-2">
          <h4 class="section-label">Allowed source CIDRs</h4>
          <div class="flex flex-wrap gap-1.5">
            {#if route.sourceCidrs && route.sourceCidrs.length > 0}
              {#each route.sourceCidrs as cidr (cidr)}
                <span class="chip chip-neutral">{cidr}</span>
              {/each}
            {:else}
              <span class="text-xs text-slate-500 dark:text-zinc-400">Cell default policy</span>
            {/if}
          </div>
        </section>

        {#if (route.hosts && route.hosts.length > 0) || (route.sni && route.sni.length > 0)}
          <section class="space-y-2">
            <h4 class="section-label">{route.hosts && route.hosts.length > 0 ? 'Virtual hosts' : 'Allowed SNI'}</h4>
            <div class="flex flex-wrap gap-1.5">
              {#each (route.hosts && route.hosts.length > 0 ? route.hosts : (route.sni ?? [])) as h (h)}
                <span class="chip chip-sky">{h}</span>
              {/each}
            </div>
          </section>
        {/if}

        <!-- Route-scoped recent audit -->
        <section class="space-y-3">
          <h4 class="section-label">
            Recent traffic <span class="ml-1 font-normal text-slate-400 dark:text-zinc-500">{routeEvents.length}</span>
          </h4>
          {#if routeEvents.length > 0}
            <ul class="divide-y divide-slate-200 overflow-hidden rounded-xl border border-slate-200 dark:divide-zinc-800 dark:border-zinc-800">
              {#each routeEvents as ev, idx (`${ev.timestamp}-${idx}`)}
                <li class="px-3.5 py-2.5">
                  <div class="flex items-center justify-between gap-3">
                    <span class="truncate font-mono text-xs font-medium">{ev.source}</span>
                    <span class="chip {ok(ev) ? 'chip-emerald' : 'chip-red'}">{ev.status || ev.closeReason || 'ok'}</span>
                  </div>
                  <div class="mt-1 flex items-center justify-between gap-3 text-[11px] text-slate-500 dark:text-zinc-400">
                    <span class="truncate">{ev.identity || 'anonymous'}</span>
                    <span class="shrink-0 font-mono whitespace-nowrap tabular-nums">
                      {formatBytes(ev.bytesIn)} in / {formatBytes(ev.bytesOut)} out
                    </span>
                  </div>
                </li>
              {/each}
            </ul>
          {:else}
            <p class="rounded-xl border border-dashed border-slate-300 px-3.5 py-4 text-center text-xs text-slate-500 dark:border-zinc-700 dark:text-zinc-400">
              No recent audit events for this route.
            </p>
          {/if}
        </section>
      </div>

      <!-- Footer actions -->
      {#if route.source === 'ui' && ((route.canEdit ?? canManageRoutes) || (route.canDelete ?? canManageRoutes))}
        <div class="flex shrink-0 gap-2 border-t border-slate-200 bg-slate-50/70 px-5 py-3.5 dark:border-zinc-800 dark:bg-zinc-950/40">
          {#if route.canEdit ?? canManageRoutes}
            <button type="button" onclick={() => onedit(route)} class="btn btn-lg btn-secondary flex-1">Edit route</button>
          {/if}
          {#if route.canDelete ?? canManageRoutes}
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
    </aside>
  </div>
{/if}
