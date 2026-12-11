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
      <div class="flex items-center justify-between border-b border-slate-200 px-5 py-4 dark:border-zinc-800">
        <div class="min-w-0">
          <div class="flex items-center gap-2">
            <h3 class="truncate font-mono text-base font-semibold">{route.name}</h3>
            <span class="chip chip-neutral rounded-full text-[10px] uppercase">
              {route.source}
            </span>
          </div>
          <p class="mt-0.5 font-mono text-xs text-slate-500 dark:text-zinc-400">
            {route.protocol}:{route.port} → {route.upstream}
          </p>
        </div>
        <button
          type="button"
          onclick={onclose}
          aria-label="Close"
          class="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-zinc-800 dark:hover:text-zinc-200"
        >
          <svg class="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M18 6L6 18M6 6l12 12" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
        </button>
      </div>

      <div class="flex-1 space-y-5 overflow-y-auto p-5">
        <!-- Proxy Toggle Card -->
        <div class="flex items-center justify-between rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-zinc-800 dark:bg-zinc-950/60">
          <div>
            <div class="text-sm font-medium">Enabled</div>
            <div class="text-xs text-slate-500 dark:text-zinc-400">
              {route.enabled ? 'Accepting traffic' : 'Paused'}
            </div>
          </div>
          <RouteSwitch
            checked={route.enabled}
            disabled={!(route.canToggle ?? canToggle)}
            label="Toggle route {route.name}"
            ontoggle={() => ontoggle(route.name)}
          />
        </div>

        <!-- Endpoint & Security Details -->
        <div class="grid grid-cols-2 gap-3 text-xs">
          <div class="rounded-lg border border-slate-200 p-3 dark:border-zinc-800">
            <div class="font-mono text-[10px] uppercase tracking-wider text-slate-400 dark:text-zinc-500">Protocol</div>
            <div class="mt-1 font-mono font-semibold uppercase">{route.protocol}</div>
          </div>
          <div class="rounded-lg border border-slate-200 p-3 dark:border-zinc-800">
            <div class="font-mono text-[10px] uppercase tracking-wider text-slate-400 dark:text-zinc-500">Inbound Auth</div>
            <div class="mt-1 font-mono font-semibold">{route.authMode || 'none'}</div>
          </div>
          <div class="rounded-lg border border-slate-200 p-3 dark:border-zinc-800">
            <div class="font-mono text-[10px] uppercase tracking-wider text-slate-400 dark:text-zinc-500">Listen Port</div>
            <div class="mt-1 font-mono font-semibold">:{route.port}</div>
          </div>
          <div class="rounded-lg border border-slate-200 p-3 dark:border-zinc-800">
            <div class="font-mono text-[10px] uppercase tracking-wider text-slate-400 dark:text-zinc-500">TLS / ACME</div>
            <div class="mt-1 font-mono font-semibold">
              {route.acme ? 'ACME (certmagic)' : route.tls ? `TLS ${route.tlsMinVersion || '1.2'}+` : 'Plain / Passthrough'}
            </div>
          </div>
          {#if route.rateLimit || route.forwardIdentity || route.crowdsec || route.reachable !== undefined}
            <div class="col-span-2 flex flex-wrap gap-2">
              {#if route.reachable === true}
                <span class="chip chip-emerald">Upstream reachable</span>
              {:else if route.reachable === false}
                <span class="chip chip-red" title={route.probeError || 'Upstream probe failed'}>
                  Upstream unreachable
                </span>
              {/if}
              {#if route.crowdsec}
                <span class="chip chip-sky">CrowdSec LAPI</span>
              {/if}
              {#if route.rateLimit}
                <span class="chip chip-amber">Rate limit: {route.rateLimit}</span>
              {/if}
              {#if route.forwardIdentity}
                <span class="chip chip-indigo">Forwards X-Alcatraz-User</span>
              {/if}
            </div>
          {/if}
          {#if route.reachable === false && route.probeError}
            <div class="col-span-2 rounded-lg border border-red-200 bg-red-50/70 px-3 py-2 font-mono text-[11px] text-red-700 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-300">
              Probe error: {route.probeError}
            </div>
          {/if}
        </div>

        <!-- Live Traffic Counters -->
        {#if route.stats}
          <div class="grid grid-cols-3 gap-2 rounded-xl border border-slate-200 bg-slate-50/70 p-3 text-center dark:border-zinc-800 dark:bg-zinc-950/60">
            <div>
              <div class="font-mono text-[10px] uppercase text-slate-400 dark:text-zinc-500">Requests</div>
              <div class="mt-0.5 font-mono text-sm font-semibold">{route.stats.totalConns}</div>
            </div>
            <div>
              <div class="font-mono text-[10px] uppercase text-slate-400 dark:text-zinc-500">In / Out</div>
              <div class="mt-0.5 font-mono text-xs font-semibold">
                {formatBytes(route.stats.bytesIn)} / {formatBytes(route.stats.bytesOut)}
              </div>
            </div>
            <div>
              <div class="font-mono text-[10px] uppercase text-slate-400 dark:text-zinc-500">Errors</div>
              <div class="mt-0.5 font-mono text-sm font-semibold {route.stats.errors > 0 ? 'text-red-600 dark:text-red-400' : ''}">
                {route.stats.errors}
              </div>
            </div>
          </div>
        {/if}

        <!-- TLS Certificate Info -->
        {#if route.tlsCert}
          <div class="rounded-xl border border-slate-200 p-3 text-xs dark:border-zinc-800">
            <div class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">
              TLS Certificate
            </div>
            <div class="mt-1.5 space-y-1 font-mono text-[11px]">
              {#if route.tlsCert.subject}
                <div><span class="text-slate-400">Subject:</span> {route.tlsCert.subject}</div>
              {/if}
              {#if route.tlsCert.issuer}
                <div><span class="text-slate-400">Issuer:</span> {route.tlsCert.issuer}</div>
              {/if}
              <div>
                <span class="text-slate-400">Expires:</span> {new Date(route.tlsCert.notAfter).toLocaleString()}
              </div>
              {#if route.tlsCert.dnsNames && route.tlsCert.dnsNames.length > 0}
                <div class="flex flex-wrap gap-1 pt-1">
                  {#each route.tlsCert.dnsNames as san (san)}
                    <span class="chip chip-neutral text-[10px]">{san}</span>
                  {/each}
                </div>
              {/if}
            </div>
          </div>
        {/if}

        <!-- Path Prefixes -->
        {#if route.paths && route.paths.length > 0}
          <div>
            <div class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">
              Path Prefixes {route.stripPathPrefix ? '(stripped upstream)' : ''}
            </div>
            <div class="mt-2 flex flex-wrap gap-1.5">
              {#each route.paths as p (p)}
                <span class="chip chip-neutral">{p}</span>
              {/each}
            </div>
          </div>
        {/if}

        <!-- Source CIDRs -->
        <div>
          <div class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">
            Allowed Source CIDRs
          </div>
          <div class="mt-2 flex flex-wrap gap-1.5">
            {#if route.sourceCidrs && route.sourceCidrs.length > 0}
              {#each route.sourceCidrs as cidr (cidr)}
                <span class="chip chip-neutral">
                  {cidr}
                </span>
              {/each}
            {:else}
              <span class="text-xs text-slate-500 dark:text-zinc-400">Cell default policy</span>
            {/if}
          </div>
        </div>

        <!-- Virtual Hosts / SNI -->
        {#if (route.hosts && route.hosts.length > 0) || (route.sni && route.sni.length > 0)}
          <div>
            <div class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">
              {route.hosts && route.hosts.length > 0 ? 'Virtual Hosts' : 'Allowed SNI'}
            </div>
            <div class="mt-2 flex flex-wrap gap-1.5">
              {#each (route.hosts && route.hosts.length > 0 ? route.hosts : route.sni ?? []) as h (h)}
                <span class="chip chip-sky">
                  {h}
                </span>
              {/each}
            </div>
          </div>
        {/if}

        <!-- Route-scoped Recent Audit -->
        <div>
          <div class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">
            Recent Traffic ({routeEvents.length})
          </div>
          <div class="mt-2 space-y-2">
            {#each routeEvents as ev, idx (`${ev.timestamp}-${idx}`)}
              <div class="rounded-lg border border-slate-200 bg-slate-50/70 p-2.5 text-xs dark:border-zinc-800 dark:bg-zinc-950/50">
                <div class="flex items-center justify-between gap-2">
                  <span class="font-mono font-medium">{ev.source}</span>
                  <span class="chip text-[10px] {ev.closeReason === 'ok' || ev.closeReason === 'closed' ? 'chip-emerald' : 'chip-red'}">
                    {ev.status || ev.closeReason || 'ok'}
                  </span>
                </div>
                <div class="mt-1 flex items-center justify-between text-[11px] text-slate-500 dark:text-zinc-400">
                  <span class="truncate">{ev.identity || 'anonymous'}</span>
                  <span class="font-mono">{ev.bytesIn}B / {ev.bytesOut}B</span>
                </div>
              </div>
            {:else}
              <p class="text-xs text-slate-500 dark:text-zinc-400">No recent audit events for this route.</p>
            {/each}
          </div>
        </div>
      </div>

      <!-- Footer actions -->
      {#if route.source === 'ui' && ((route.canEdit ?? canManageRoutes) || (route.canDelete ?? canManageRoutes))}
        <div class="flex gap-2 border-t border-slate-200 px-5 py-3.5 dark:border-zinc-800">
          {#if route.canEdit ?? canManageRoutes}
            <button
              type="button"
              onclick={() => onedit(route)}
              class="flex-1 rounded-lg border border-sky-300 bg-sky-50 px-3 py-2 text-xs font-medium text-sky-700 hover:bg-sky-100 dark:border-sky-900 dark:bg-sky-950/60 dark:text-sky-300 dark:hover:bg-sky-950"
            >
              Edit route
            </button>
          {/if}
          {#if route.canDelete ?? canManageRoutes}
            <button
              type="button"
              onclick={() => ondelete(route.name)}
              class="flex-1 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-xs font-medium text-red-700 hover:bg-red-100 dark:border-red-900 dark:bg-red-950/60 dark:text-red-400 dark:hover:bg-red-950"
            >
              Delete route
            </button>
          {/if}
        </div>
      {/if}
    </aside>
  </div>
{/if}
