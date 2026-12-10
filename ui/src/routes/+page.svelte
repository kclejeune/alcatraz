<script lang="ts">
  import { onMount } from 'svelte';
  import { api, hasCeiling, type AuditEvent, type CellStatusResponse, type RouteSummary } from '$lib/api';

  let status = $state<CellStatusResponse | null>(null);
  let routes = $state<RouteSummary[]>([]);
  let events = $state<AuditEvent[]>([]);
  let errorMsg = $state<string | null>(null);
  let noticeMsg = $state<string | null>(null);
  let loading = $state(true);
  let auditFilter = $state('');

  // Dynamic route creation form state (visible when uiMode >= routes).
  let showAddForm = $state(false);
  let newName = $state('');
  let newProtocol = $state('tcp');
  let newPort = $state(8080);
  let newUpstreamHost = $state('');
  let newUpstreamPort = $state(80);

  let canToggle = $derived(hasCeiling(status?.uiMode, 'toggle'));
  let canManageRoutes = $derived(hasCeiling(status?.uiMode, 'routes'));
  let canReload = $derived(hasCeiling(status?.uiMode, 'networks'));

  let filteredEvents = $derived.by(() => {
    const q = auditFilter.trim().toLowerCase();
    const reversed = [...events].reverse();
    if (!q) return reversed;
    return reversed.filter(
      (ev) =>
        ev.route?.toLowerCase().includes(q) ||
        ev.source?.toLowerCase().includes(q) ||
        ev.identity?.toLowerCase().includes(q) ||
        ev.closeReason?.toLowerCase().includes(q),
    );
  });

  async function refresh() {
    try {
      const [st, rt, au] = await Promise.all([api.status(), api.routes(), api.audit()]);
      status = st;
      routes = rt.routes ?? [];
      events = au.events ?? [];
      errorMsg = null;
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : String(err);
    } finally {
      loading = false;
    }
  }

  async function handleToggle(name: string) {
    noticeMsg = null;
    try {
      const res = await api.toggleRoute(name);
      noticeMsg = `Route "${res.route}" ${res.enabled ? 'enabled' : 'disabled'}.`;
      await refresh();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : String(err);
    }
  }

  async function handleAddRoute(e: SubmitEvent) {
    e.preventDefault();
    noticeMsg = null;
    try {
      await api.addRoute({
        name: newName.trim(),
        listen: { port: Number(newPort), protocol: newProtocol },
        upstream: { host: newUpstreamHost.trim(), port: Number(newUpstreamPort) },
        auth: { inbound: { mode: 'none' } },
      });
      noticeMsg = `Added dynamic route "${newName.trim()}".`;
      newName = '';
      newUpstreamHost = '';
      showAddForm = false;
      await refresh();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : String(err);
    }
  }

  async function handleDeleteRoute(name: string) {
    noticeMsg = null;
    try {
      await api.deleteRoute(name);
      noticeMsg = `Deleted dynamic route "${name}".`;
      await refresh();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : String(err);
    }
  }

  async function handleReload() {
    noticeMsg = null;
    try {
      await api.reloadTLS();
      noticeMsg = 'Triggered TLS certificate reload.';
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : String(err);
    }
  }

  onMount(() => {
    refresh();
    const timer = setInterval(refresh, 5000);
    return () => clearInterval(timer);
  });
</script>

<div class="min-h-screen flex flex-col">
  <header class="sticky top-0 z-20 border-b border-zinc-200 bg-white/85 backdrop-blur dark:border-zinc-800 dark:bg-zinc-900/85">
    <div class="mx-auto flex h-14 max-w-6xl items-center justify-between px-4 sm:px-6">
      <div class="flex items-center gap-2.5">
        <svg viewBox="0 0 100 100" class="h-5 w-5 text-sky-700 dark:text-sky-400" aria-hidden="true">
          <path fill="currentColor" d="M20 12H56C62.6 12 68 17.4 68 24V34H58V24C58 22.9 57.1 22 56 22H20C18.9 22 18 22.9 18 24V76C18 77.1 18.9 78 20 78H56C57.1 78 58 77.1 58 76V66H68V76C68 82.6 62.6 88 56 88H20C13.4 88 8 82.6 8 76V24C8 17.4 13.4 12 20 12Z" />
          <path fill="currentColor" d="M27 20H35V80H27V20Z" />
          <path fill="currentColor" d="M43 20H51V80H43V20Z" />
          <path fill="currentColor" d="M56 45H78L69 36L75 30L95 50L75 70L69 64L78 55H56V45Z" />
        </svg>
        <span class="font-semibold tracking-tight">Alcatraz</span>
        {#if status}
          <span class="rounded-full border border-zinc-200 bg-zinc-100 px-2.5 py-0.5 font-mono text-xs dark:border-zinc-700 dark:bg-zinc-800">
            {status.cell}
          </span>
        {/if}
      </div>

      <div class="flex items-center gap-2.5 text-xs">
        {#if status}
          <span class="text-zinc-500 dark:text-zinc-400">
            Ceiling: <code class="font-mono font-medium text-zinc-900 dark:text-zinc-100">{status.uiMode}</code>
          </span>
        {/if}
        {#if canReload}
          <button
            type="button"
            onclick={handleReload}
            class="rounded-md border border-zinc-300 bg-white px-2.5 py-1 font-medium text-zinc-700 hover:bg-zinc-50 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-200 dark:hover:bg-zinc-700"
          >
            Reload TLS
          </button>
        {/if}
        <button
          type="button"
          onclick={refresh}
          class="rounded-md bg-sky-700 px-2.5 py-1 font-medium text-white hover:bg-sky-800 dark:bg-sky-600 dark:hover:bg-sky-500"
        >
          Refresh
        </button>
      </div>
    </div>
  </header>

  <main class="mx-auto w-full max-w-6xl flex-1 space-y-6 px-4 py-6 sm:px-6">
    {#if errorMsg}
      <div class="rounded-lg border border-red-300 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900 dark:bg-red-950/60 dark:text-red-300">
        {errorMsg}
      </div>
    {/if}
    {#if noticeMsg}
      <div class="rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/60 dark:text-emerald-300">
        {noticeMsg}
      </div>
    {/if}

    <section class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
      <div class="rounded-xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900">
        <div class="font-mono text-[11px] uppercase tracking-wider text-zinc-500">Driver</div>
        <div class="mt-1 text-lg font-semibold">{status?.driver ?? (loading ? '...' : '-')}</div>
      </div>
      <div class="rounded-xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900">
        <div class="font-mono text-[11px] uppercase tracking-wider text-zinc-500">Status</div>
        <div class="mt-1 text-lg font-semibold {status?.up ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'}">
          {status ? (status.up ? 'Up' : 'Down') : '...'}
        </div>
      </div>
      <div class="rounded-xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900">
        <div class="font-mono text-[11px] uppercase tracking-wider text-zinc-500">Overlay Peers</div>
        <div class="mt-1 font-mono text-lg font-semibold">{status?.peers ?? '-'}</div>
      </div>
      <div class="rounded-xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900">
        <div class="font-mono text-[11px] uppercase tracking-wider text-zinc-500">Role</div>
        <div class="mt-1 font-mono text-sm font-semibold">{status?.role ?? '-'}</div>
      </div>
    </section>

    <section class="rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
      <div class="flex items-center justify-between border-b border-zinc-200 px-4 py-3 dark:border-zinc-800">
        <h2 class="font-mono text-xs font-semibold uppercase tracking-wider text-zinc-500">Routes</h2>
        {#if canManageRoutes}
          <button
            type="button"
            onclick={() => (showAddForm = !showAddForm)}
            class="rounded-md bg-sky-700 px-2.5 py-1 text-xs font-medium text-white hover:bg-sky-800 dark:bg-sky-600"
          >
            {showAddForm ? 'Cancel' : 'Add dynamic route'}
          </button>
        {/if}
      </div>

      {#if showAddForm && canManageRoutes}
        <form onsubmit={handleAddRoute} class="grid gap-3 border-b border-zinc-200 bg-zinc-50 p-4 sm:grid-cols-5 dark:border-zinc-800 dark:bg-zinc-950">
          <input
            bind:value={newName}
            required
            placeholder="route-name"
            class="rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 font-mono text-xs dark:border-zinc-700 dark:bg-zinc-900"
          />
          <select
            bind:value={newProtocol}
            class="rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 font-mono text-xs dark:border-zinc-700 dark:bg-zinc-900"
          >
            <option value="tcp">tcp</option>
            <option value="udp">udp</option>
            <option value="http">http</option>
          </select>
          <input
            type="number"
            bind:value={newPort}
            min="1"
            max="65535"
            required
            placeholder="listen port"
            class="rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 font-mono text-xs dark:border-zinc-700 dark:bg-zinc-900"
          />
          <div class="flex gap-1.5">
            <input
              bind:value={newUpstreamHost}
              required
              placeholder="upstream host"
              class="min-w-0 flex-1 rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 font-mono text-xs dark:border-zinc-700 dark:bg-zinc-900"
            />
            <input
              type="number"
              bind:value={newUpstreamPort}
              min="1"
              max="65535"
              required
              class="w-20 rounded-md border border-zinc-300 bg-white px-2 py-1.5 font-mono text-xs dark:border-zinc-700 dark:bg-zinc-900"
            />
          </div>
          <button type="submit" class="rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800">
            Save route
          </button>
        </form>
      {/if}

      <div class="overflow-x-auto">
        <table class="w-full text-left text-sm">
          <thead class="border-b border-zinc-200 text-xs text-zinc-500 dark:border-zinc-800">
            <tr>
              <th class="px-4 py-2.5 font-medium">Name</th>
              <th class="px-4 py-2.5 font-medium">Listen</th>
              <th class="px-4 py-2.5 font-medium">Upstream</th>
              <th class="px-4 py-2.5 font-medium">Origin</th>
              <th class="px-4 py-2.5 font-medium">State</th>
              <th class="px-4 py-2.5 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-zinc-200 dark:divide-zinc-800">
            {#each routes as route (route.name)}
              <tr>
                <td class="px-4 py-2.5 font-mono text-xs font-medium">{route.name}</td>
                <td class="px-4 py-2.5 font-mono text-xs">{route.protocol}:{route.port}</td>
                <td class="px-4 py-2.5 font-mono text-xs">{route.upstream}</td>
                <td class="px-4 py-2.5 text-xs text-zinc-500">{route.source}</td>
                <td class="px-4 py-2.5 text-xs">
                  <span class={route.enabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-zinc-400'}>
                    {route.enabled ? 'enabled' : 'disabled'}
                  </span>
                </td>
                <td class="px-4 py-2.5 text-right space-x-2">
                  <button
                    type="button"
                    disabled={!canToggle}
                    onclick={() => handleToggle(route.name)}
                    class="rounded-md border border-zinc-300 px-2.5 py-1 text-xs font-medium hover:bg-zinc-50 disabled:cursor-not-allowed disabled:opacity-40 dark:border-zinc-700 dark:hover:bg-zinc-800"
                  >
                    {route.enabled ? 'Disable' : 'Enable'}
                  </button>
                  {#if route.source === 'ui' && canManageRoutes}
                    <button
                      type="button"
                      onclick={() => handleDeleteRoute(route.name)}
                      class="rounded-md border border-red-300 px-2.5 py-1 text-xs font-medium text-red-700 hover:bg-red-50 dark:border-red-900 dark:text-red-400 dark:hover:bg-red-950"
                    >
                      Delete
                    </button>
                  {/if}
                </td>
              </tr>
            {:else}
              <tr>
                <td colspan="6" class="px-4 py-6 text-center text-xs text-zinc-500">No routes configured.</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>

    <section class="rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-200 px-4 py-3 dark:border-zinc-800">
        <h2 class="font-mono text-xs font-semibold uppercase tracking-wider text-zinc-500">Recent Audit Events</h2>
        <input
          bind:value={auditFilter}
          placeholder="Filter by route, source, identity..."
          class="rounded-md border border-zinc-300 bg-white px-2.5 py-1 text-xs dark:border-zinc-700 dark:bg-zinc-950"
        />
      </div>
      <div class="overflow-x-auto">
        <table class="w-full text-left text-sm">
          <thead class="border-b border-zinc-200 text-xs text-zinc-500 dark:border-zinc-800">
            <tr>
              <th class="px-4 py-2.5 font-medium">Timestamp</th>
              <th class="px-4 py-2.5 font-medium">Route</th>
              <th class="px-4 py-2.5 font-medium">Source</th>
              <th class="px-4 py-2.5 font-medium">Identity</th>
              <th class="px-4 py-2.5 font-medium">Bytes (in/out)</th>
              <th class="px-4 py-2.5 font-medium">Result</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-zinc-200 dark:divide-zinc-800">
            {#each filteredEvents as ev, idx (`${ev.timestamp}-${idx}`)}
              <tr>
                <td class="px-4 py-2 font-mono text-xs text-zinc-500">{ev.timestamp}</td>
                <td class="px-4 py-2 font-mono text-xs">{ev.route}</td>
                <td class="px-4 py-2 font-mono text-xs">{ev.source}</td>
                <td class="px-4 py-2 text-xs">{ev.identity || '-'}</td>
                <td class="px-4 py-2 font-mono text-xs">{ev.bytesIn} / {ev.bytesOut}</td>
                <td class="px-4 py-2 font-mono text-xs">{ev.closeReason || ev.status || '-'}</td>
              </tr>
            {:else}
              <tr>
                <td colspan="6" class="px-4 py-6 text-center text-xs text-zinc-500">No audit events recorded yet.</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  </main>
</div>
