<script lang="ts">
  import { onMount } from 'svelte';
  import {
    api,
    hasCeiling,
    type AuditEvent,
    type CellStatusResponse,
    type NewRouteInput,
    type PeerInfo,
    type RouteSummary,
  } from '$lib/api';
  import AddRouteModal from '$lib/components/AddRouteModal.svelte';
  import RouteDrawer from '$lib/components/RouteDrawer.svelte';
  import RouteSwitch from '$lib/components/RouteSwitch.svelte';
  import TopologyGraph from '$lib/components/TopologyGraph.svelte';

  type Tab = 'topology' | 'routes' | 'audit';
  type ThemePref = 'system' | 'light' | 'dark';

  let activeTab = $state<Tab>('topology');
  let themePref = $state<ThemePref>('system');

  let status = $state<CellStatusResponse | null>(null);
  let routes = $state<RouteSummary[]>([]);
  let peers = $state<PeerInfo[]>([]);
  let events = $state<AuditEvent[]>([]);
  let errorMsg = $state<string | null>(null);
  let noticeMsg = $state<string | null>(null);
  let loading = $state(true);

  let routeFilter = $state('');
  let auditFilter = $state('');
  let auditRouteFilter = $state('');
  let auditStatusFilter = $state('');
  let selectedRouteName = $state<string | null>(null);
  let showAddModal = $state(false);
  let editingRoute = $state<RouteSummary | null>(null);

  let canToggle = $derived(hasCeiling(status?.uiMode, 'toggle'));
  let canManageRoutes = $derived(
    status?.canCreateRoute !== undefined ? status.canCreateRoute : hasCeiling(status?.uiMode, 'routes'),
  );
  let canReload = $derived(
    status?.canReload !== undefined ? status.canReload : hasCeiling(status?.uiMode, 'networks'),
  );

  let enabledRoutesCount = $derived(routes.filter((r) => r.enabled).length);
  let selectedRoute = $derived(routes.find((r) => r.name === selectedRouteName) ?? null);

  let filteredRoutes = $derived.by(() => {
    const q = routeFilter.trim().toLowerCase();
    if (!q) return routes;
    return routes.filter(
      (r) =>
        r.name.toLowerCase().includes(q) ||
        r.protocol.toLowerCase().includes(q) ||
        r.upstream.toLowerCase().includes(q) ||
        String(r.port).includes(q),
    );
  });

  let filteredEvents = $derived.by(() => {
    const q = auditFilter.trim().toLowerCase();
    const st = auditStatusFilter.trim();
    return [...events].reverse().filter((ev) => {
      if (auditRouteFilter && ev.route !== auditRouteFilter) return false;
      if (st && String(ev.status || '') !== st) return false;
      if (!q) return true;
      return (
        ev.route?.toLowerCase().includes(q) ||
        ev.source?.toLowerCase().includes(q) ||
        ev.identity?.toLowerCase().includes(q) ||
        ev.closeReason?.toLowerCase().includes(q) ||
        String(ev.status || '').includes(q)
      );
    });
  });

  function applyTheme(pref: ThemePref) {
    const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
    const isDark = pref === 'dark' || (pref === 'system' && prefersDark);
    document.documentElement.classList.toggle('dark', isDark);
  }

  function cycleTheme() {
    const order: ThemePref[] = ['system', 'light', 'dark'];
    const next = order[(order.indexOf(themePref) + 1) % order.length];
    themePref = next;
    try {
      localStorage.setItem('alcatraz-theme', next);
    } catch {
      // ignore storage restrictions
    }
    applyTheme(next);
  }

  let refreshSeq = 0;
  let pendingToggles = $state<Record<string, boolean>>({});

  async function loadPeers() {
    try {
      const pr = await api.peers();
      peers = pr.peers ?? [];
    } catch {
      peers = [];
    }
  }

  $effect(() => {
    if (showAddModal && canManageRoutes) {
      void loadPeers();
    }
  });

  async function refresh() {
    const seq = ++refreshSeq;
    try {
      const [st, rt, au] = await Promise.all([api.status(), api.routes(), api.audit()]);
      if (seq !== refreshSeq) return;
      status = st;
      routes = rt.routes ?? [];
      events = au.events ?? [];
      errorMsg = null;
    } catch (err) {
      if (seq !== refreshSeq) return;
      const msg = err instanceof Error ? err.message : String(err);
      errorMsg = msg;
      if (msg.includes('401') || msg.includes('403') || msg.toLowerCase().includes('unauthorized')) {
        status = null;
        routes = [];
        peers = [];
        events = [];
        selectedRouteName = null;
      }
    } finally {
      if (seq === refreshSeq) loading = false;
    }
  }

  async function handleToggle(name: string) {
    if (pendingToggles[name]) return;
    pendingToggles = { ...pendingToggles, [name]: true };
    noticeMsg = null;
    try {
      const res = await api.toggleRoute(name);
      noticeMsg = `Route "${res.route}" ${res.enabled ? 'enabled' : 'disabled'}.`;
      await refresh();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : String(err);
    } finally {
      const next = { ...pendingToggles };
      delete next[name];
      pendingToggles = next;
    }
  }

  async function handleSaveRoute(input: NewRouteInput, isEdit: boolean) {
    noticeMsg = null;
    try {
      if (isEdit) {
        await api.updateRoute(input.name, input);
        noticeMsg = `Updated dynamic route "${input.name}".`;
      } else {
        await api.addRoute(input);
        noticeMsg = `Added dynamic route "${input.name}".`;
      }
      editingRoute = null;
      await refresh();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : String(err);
      throw err;
    }
  }

  function handleEditRoute(route: RouteSummary) {
    editingRoute = route;
    showAddModal = true;
  }

  async function handleDeleteRoute(name: string) {
    noticeMsg = null;
    try {
      await api.deleteRoute(name);
      if (selectedRouteName === name) selectedRouteName = null;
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
      noticeMsg = 'Reloaded declarative config and TLS certificates.';
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : String(err);
    }
  }

  onMount(() => {
    try {
      const saved = localStorage.getItem('alcatraz-theme');
      if (saved === 'light' || saved === 'dark' || saved === 'system') {
        themePref = saved;
      }
    } catch {
      // ignore
    }
    applyTheme(themePref);

    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const onSchemeChange = () => {
      if (themePref === 'system') applyTheme('system');
    };
    mq.addEventListener('change', onSchemeChange);

    refresh();
    const timer = setInterval(refresh, 5000);
    return () => {
      clearInterval(timer);
      mq.removeEventListener('change', onSchemeChange);
    };
  });
</script>

<div class="flex min-h-screen flex-col">
  <!-- Header -->
  <header class="sticky top-0 z-20 border-b border-slate-200 bg-white/85 backdrop-blur dark:border-zinc-800 dark:bg-zinc-900/85">
    <div class="mx-auto flex h-14 max-w-6xl items-center justify-between gap-2 px-4 sm:px-6">
      <div class="flex min-w-0 items-center gap-2.5">
        <svg viewBox="0 0 100 100" class="h-5 w-5 shrink-0 text-sky-700 dark:text-sky-400" aria-hidden="true">
          <path fill="currentColor" d="M20 12H56C62.6 12 68 17.4 68 24V34H58V24C58 22.9 57.1 22 56 22H20C18.9 22 18 22.9 18 24V76C18 77.1 18.9 78 20 78H56C57.1 78 58 77.1 58 76V66H68V76C68 82.6 62.6 88 56 88H20C13.4 88 8 82.6 8 76V24C8 17.4 13.4 12 20 12Z" />
          <path fill="currentColor" d="M27 20H35V80H27V20Z" />
          <path fill="currentColor" d="M43 20H51V80H43V20Z" />
          <path fill="currentColor" d="M56 45H78L69 36L75 30L95 50L75 70L69 64L78 55H56V45Z" />
        </svg>
        <span class="font-semibold tracking-tight">Alcatraz</span>
        {#if status}
          <span class="chip chip-neutral gap-1.5 rounded-full">
            <span class="h-1.5 w-1.5 rounded-full {status.up ? 'bg-emerald-500' : 'bg-red-500'}"></span>
            {status.cell}
          </span>
        {/if}
      </div>

      <div class="flex shrink-0 items-center gap-2 text-xs">
        {#if status?.user}
          <span class="chip chip-sky hidden sm:inline-flex" title={status.groups?.length ? `Groups: ${status.groups.join(', ')}` : 'Signed-in user'}>
            {status.user}
          </span>
        {/if}
        {#if status}
          <span class="hidden text-slate-500 sm:inline dark:text-zinc-400">
            Ceiling: <code class="font-mono font-medium text-slate-900 dark:text-zinc-100">{status.uiMode}</code>
          </span>
        {/if}

        <button
          type="button"
          onclick={cycleTheme}
          title="Theme: {themePref} (click to cycle)"
          aria-label="Theme: {themePref}"
          class="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-200 dark:hover:bg-zinc-700"
        >
          {#if themePref === 'dark'}
            <svg class="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <path d="M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
          {:else if themePref === 'light'}
            <svg class="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <circle cx="12" cy="12" r="5" />
              <path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42" stroke-linecap="round" />
            </svg>
          {:else}
            <svg class="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <rect x="2" y="3" width="20" height="14" rx="2" />
              <path d="M8 21h8M12 17v4" stroke-linecap="round" />
            </svg>
          {/if}
          <span class="hidden capitalize sm:inline">{themePref}</span>
        </button>

        {#if canReload}
          <button
            type="button"
            onclick={handleReload}
            class="hidden rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50 sm:inline-flex dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-200 dark:hover:bg-zinc-700"
          >
            Reload TLS
          </button>
        {/if}

        <button
          type="button"
          onclick={refresh}
          class="rounded-lg bg-sky-700 px-3 py-1.5 font-medium text-white hover:bg-sky-800 dark:bg-sky-600 dark:hover:bg-sky-500"
        >
          Refresh
        </button>
      </div>
    </div>
  </header>

  <main class="mx-auto w-full max-w-6xl flex-1 space-y-5 px-4 py-5 sm:px-6 sm:py-6">
    {#if errorMsg}
      <div class="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900 dark:bg-red-950/60 dark:text-red-300">
        {errorMsg}
      </div>
    {/if}
    {#if noticeMsg}
      <div class="rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/60 dark:text-emerald-300">
        {noticeMsg}
      </div>
    {/if}

    <!-- KPI Strip -->
    <section class="grid grid-cols-2 gap-3 lg:grid-cols-4">
      <div class="rounded-xl border border-slate-200 bg-white p-3.5 sm:p-4 dark:border-zinc-800 dark:bg-zinc-900">
        <div class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-400">Driver</div>
        <div class="mt-1 text-base font-semibold sm:text-lg">{status?.driver ?? (loading ? '...' : '-')}</div>
      </div>
      <div class="rounded-xl border border-slate-200 bg-white p-3.5 sm:p-4 dark:border-zinc-800 dark:bg-zinc-900">
        <div class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-400">Status</div>
        <div class="mt-1 flex items-center gap-2 text-base font-semibold sm:text-lg {status?.up ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'}">
          <span class="h-2 w-2 rounded-full {status?.up ? 'bg-emerald-500' : 'bg-red-500'}"></span>
          {status ? (status.up ? 'Connected' : 'Down') : '...'}
        </div>
      </div>
      <div class="rounded-xl border border-slate-200 bg-white p-3.5 sm:p-4 dark:border-zinc-800 dark:bg-zinc-900">
        <div class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-400">Peers</div>
        <div class="mt-1 font-mono text-base font-semibold sm:text-lg">{status?.peers ?? '-'}</div>
      </div>
      <div class="rounded-xl border border-slate-200 bg-white p-3.5 sm:p-4 dark:border-zinc-800 dark:bg-zinc-900">
        <div class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-400">Active Routes</div>
        <div class="mt-1 font-mono text-base font-semibold sm:text-lg">
          {enabledRoutesCount} <span class="text-xs font-normal text-slate-400">/ {routes.length}</span>
        </div>
      </div>
    </section>

    <!-- View Tabs + Primary Action -->
    <div class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3 dark:border-zinc-800">
      <nav class="flex gap-1 rounded-xl border border-slate-200 bg-slate-100/80 p-1 dark:border-zinc-800 dark:bg-zinc-900" aria-label="Dashboard views">
        <button
          type="button"
          onclick={() => (activeTab = 'topology')}
          class="rounded-lg px-3 py-1.5 text-xs font-medium transition-colors {activeTab === 'topology'
            ? 'bg-white text-slate-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-100'
            : 'text-slate-600 hover:text-slate-900 dark:text-zinc-400 dark:hover:text-zinc-200'}"
        >
          Topology
        </button>
        <button
          type="button"
          onclick={() => (activeTab = 'routes')}
          class="rounded-lg px-3 py-1.5 text-xs font-medium transition-colors {activeTab === 'routes'
            ? 'bg-white text-slate-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-100'
            : 'text-slate-600 hover:text-slate-900 dark:text-zinc-400 dark:hover:text-zinc-200'}"
        >
          Routes ({routes.length})
        </button>
        <button
          type="button"
          onclick={() => (activeTab = 'audit')}
          class="rounded-lg px-3 py-1.5 text-xs font-medium transition-colors {activeTab === 'audit'
            ? 'bg-white text-slate-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-100'
            : 'text-slate-600 hover:text-slate-900 dark:text-zinc-400 dark:hover:text-zinc-200'}"
        >
          Audit ({events.length})
        </button>
      </nav>

      {#if canManageRoutes}
        <button
          type="button"
          onclick={() => (showAddModal = true)}
          class="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-800 dark:bg-sky-600 dark:hover:bg-sky-500"
        >
          <svg class="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
            <path d="M12 5v14M5 12h14" stroke-linecap="round" />
          </svg>
          Add Route
        </button>
      {/if}
    </div>

    <!-- TOPOLOGY TAB -->
    {#if activeTab === 'topology'}
      <section class="rounded-2xl border border-slate-200 bg-white p-4 sm:p-5 dark:border-zinc-800 dark:bg-zinc-900">
        <TopologyGraph
          {status}
          {routes}
          selectedRoute={selectedRouteName}
          {canToggle}
          onselect={(r) => (selectedRouteName = r.name)}
          ontoggle={handleToggle}
        />
      </section>
    {/if}

    <!-- ROUTES TAB -->
    {#if activeTab === 'routes'}
      <section class="rounded-2xl border border-slate-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
        <div class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3 dark:border-zinc-800">
          <h2 class="font-mono text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-400">
            Proxy Routes
          </h2>
          <input
            bind:value={routeFilter}
            placeholder="Filter routes..."
            class="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs focus:border-sky-600 focus:outline-none sm:w-56 dark:border-zinc-700 dark:bg-zinc-950"
          />
        </div>

        <!-- Desktop Table -->
        <div class="hidden overflow-x-auto md:block">
          <table class="w-full text-left text-sm">
            <thead class="border-b border-slate-200 text-xs text-slate-500 dark:border-zinc-800 dark:text-zinc-400">
              <tr>
                <th class="px-4 py-2.5 font-medium">Route</th>
                <th class="px-4 py-2.5 font-medium">Listen</th>
                <th class="px-4 py-2.5 font-medium">Upstream</th>
                <th class="px-4 py-2.5 font-medium">Auth</th>
                <th class="px-4 py-2.5 font-medium">Origin</th>
                <th class="px-4 py-2.5 text-right font-medium">Active</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-200 dark:divide-zinc-800">
              {#each filteredRoutes as route (route.name)}
                <tr
                  tabindex="0"
                  onclick={() => (selectedRouteName = route.name)}
                  onkeydown={(e) => {
                    if ((e.target as HTMLElement)?.closest('button')) return;
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      selectedRouteName = route.name;
                    }
                  }}
                  class="cursor-pointer transition-colors hover:bg-slate-50 dark:hover:bg-zinc-800/50"
                >
                  <td class="px-4 py-3 font-mono text-xs font-semibold">
                    <span class="inline-flex items-center gap-1.5">
                      {#if route.reachable === true}
                        <span class="h-2 w-2 rounded-full bg-emerald-500" title="Upstream reachable"></span>
                      {:else if route.reachable === false}
                        <span class="h-2 w-2 rounded-full bg-red-500" title={route.probeError || 'Upstream unreachable'}></span>
                      {/if}
                      {route.name}
                    </span>
                  </td>
                  <td class="px-4 py-3 font-mono text-xs">{route.protocol}:{route.port}</td>
                  <td class="px-4 py-3 font-mono text-xs text-slate-600 dark:text-zinc-300">
                    <div>{route.upstream}</div>
                    {#if route.stats}
                      <div class="text-[10px] text-slate-400 dark:text-zinc-500">
                        {route.stats.totalConns} reqs · {route.stats.errors} err
                      </div>
                    {/if}
                  </td>
                  <td class="px-4 py-3 font-mono text-xs text-slate-500 dark:text-zinc-400">
                    {route.authMode || 'none'}
                    {#if route.crowdsec}
                      <span class="chip chip-sky ml-1 text-[10px]">crowdsec</span>
                    {/if}
                  </td>
                  <td class="px-4 py-3 text-xs">
                    <span class="chip chip-neutral rounded-full text-[10px]">
                      {route.source}
                    </span>
                  </td>
                  <td class="px-4 py-3 text-right">
                    <div class="inline-flex items-center justify-end gap-2">
                      <RouteSwitch
                        checked={route.enabled}
                        disabled={!(route.canToggle ?? canToggle) || Boolean(pendingToggles[route.name])}
                        label="Toggle route {route.name}"
                        ontoggle={() => handleToggle(route.name)}
                      />
                    </div>
                  </td>
                </tr>
              {:else}
                <tr>
                  <td colspan="6" class="px-4 py-8 text-center text-xs text-slate-500 dark:text-zinc-400">
                    No matching routes.
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>

        <!-- Mobile Route Cards -->
        <div class="divide-y divide-slate-200 md:hidden dark:divide-zinc-800">
          {#each filteredRoutes as route (route.name)}
            <div
              role="button"
              tabindex="0"
              onclick={() => (selectedRouteName = route.name)}
              onkeydown={(e) => {
                if ((e.target as HTMLElement)?.closest('button')) return;
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  selectedRouteName = route.name;
                }
              }}
              class="flex items-center justify-between gap-3 p-4"
            >
              <div class="min-w-0 flex-1">
                <div class="flex items-center gap-2">
                  <span class="truncate font-mono text-xs font-semibold">{route.name}</span>
                  <span class="chip chip-neutral text-[10px] uppercase">
                    {route.protocol}
                  </span>
                </div>
                <div class="mt-1 truncate font-mono text-[11px] text-slate-500 dark:text-zinc-400">
                  :{route.port} → {route.upstream}
                </div>
              </div>
              <RouteSwitch
                checked={route.enabled}
                disabled={!(route.canToggle ?? canToggle) || Boolean(pendingToggles[route.name])}
                label="Toggle route {route.name}"
                ontoggle={() => handleToggle(route.name)}
              />
            </div>
          {:else}
            <div class="p-6 text-center text-xs text-slate-500 dark:text-zinc-400">No matching routes.</div>
          {/each}
        </div>
      </section>
    {/if}

    <!-- AUDIT LOG TAB -->
    {#if activeTab === 'audit'}
      <section class="rounded-2xl border border-slate-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
        <div class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3 dark:border-zinc-800">
          <h2 class="font-mono text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-400">
            Audit Log
          </h2>
          <div class="flex flex-wrap items-center gap-2">
            <select
              bind:value={auditRouteFilter}
              aria-label="Filter by route"
              class="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs focus:border-sky-600 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950"
            >
              <option value="">All routes</option>
              {#each routes as r (r.name)}
                <option value={r.name}>{r.name}</option>
              {/each}
            </select>
            <input
              bind:value={auditStatusFilter}
              placeholder="Status (e.g. 403)"
              class="w-32 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs focus:border-sky-600 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950"
            />
            <input
              bind:value={auditFilter}
              placeholder="Filter by source, identity..."
              class="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs focus:border-sky-600 focus:outline-none sm:w-56 dark:border-zinc-700 dark:bg-zinc-950"
            />
          </div>
        </div>

        <!-- Desktop Audit Table -->
        <div class="hidden overflow-x-auto md:block">
          <table class="w-full text-left text-sm">
            <thead class="border-b border-slate-200 text-xs text-slate-500 dark:border-zinc-800 dark:text-zinc-400">
              <tr>
                <th class="px-4 py-2.5 font-medium">Timestamp</th>
                <th class="px-4 py-2.5 font-medium">Route</th>
                <th class="px-4 py-2.5 font-medium">Source</th>
                <th class="px-4 py-2.5 font-medium">Identity</th>
                <th class="px-4 py-2.5 font-medium">Bytes (in/out)</th>
                <th class="px-4 py-2.5 font-medium">Result</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-200 dark:divide-zinc-800">
              {#each filteredEvents as ev, idx (`${ev.timestamp}-${idx}`)}
                <tr>
                  <td class="px-4 py-2.5 font-mono text-xs text-slate-500 dark:text-zinc-400">{ev.timestamp}</td>
                  <td class="px-4 py-2.5 font-mono text-xs font-medium">{ev.route}</td>
                  <td class="px-4 py-2.5 font-mono text-xs">{ev.source}</td>
                  <td class="px-4 py-2.5 text-xs">{ev.identity || '-'}</td>
                  <td class="px-4 py-2.5 font-mono text-xs">{ev.bytesIn} / {ev.bytesOut}</td>
                  <td class="px-4 py-2.5 font-mono text-xs">
                    <span class="chip {ev.closeReason === 'ok' || ev.closeReason === 'closed' ? 'chip-emerald' : 'chip-red'}">
                      {ev.status || ev.closeReason || '-'}
                    </span>
                  </td>
                </tr>
              {:else}
                <tr>
                  <td colspan="6" class="px-4 py-8 text-center text-xs text-slate-500 dark:text-zinc-400">
                    No audit events recorded yet.
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>

        <!-- Mobile Audit Cards -->
        <div class="divide-y divide-slate-200 md:hidden dark:divide-zinc-800">
          {#each filteredEvents as ev, idx (`${ev.timestamp}-${idx}`)}
            <div class="space-y-1 p-3.5 text-xs">
              <div class="flex items-center justify-between gap-2">
                <span class="font-mono font-semibold">{ev.route}</span>
                <span class="chip text-[10px] {ev.closeReason === 'ok' || ev.closeReason === 'closed' ? 'chip-emerald' : 'chip-red'}">
                  {ev.status || ev.closeReason || '-'}
                </span>
              </div>
              <div class="flex items-center justify-between text-[11px] text-slate-500 dark:text-zinc-400">
                <span class="font-mono">{ev.source}</span>
                <span class="font-mono">{ev.bytesIn}B / {ev.bytesOut}B</span>
              </div>
              <div class="truncate text-[11px] text-slate-500 dark:text-zinc-400">
                {ev.identity || 'anonymous'} · {ev.timestamp}
              </div>
            </div>
          {:else}
            <div class="p-6 text-center text-xs text-slate-500 dark:text-zinc-400">
              No audit events recorded yet.
            </div>
          {/each}
        </div>
      </section>
    {/if}
  </main>
</div>

<RouteDrawer
  route={selectedRoute}
  {events}
  {canToggle}
  {canManageRoutes}
  onclose={() => (selectedRouteName = null)}
  ontoggle={handleToggle}
  onedit={handleEditRoute}
  ondelete={handleDeleteRoute}
/>

<AddRouteModal
  open={showAddModal}
  editRoute={editingRoute}
  {peers}
  onclose={() => {
    showAddModal = false;
    editingRoute = null;
  }}
  onsubmit={handleSaveRoute}
/>
