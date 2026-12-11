<script lang="ts">
  import { onMount } from 'svelte';
  import {
    api,
    hasCeiling,
    type AuditEvent,
    type CellStatusResponse,
    type FleetCellSummary,
    type FleetSnapshot,
    type NewRouteInput,
    type PeerInfo,
    type RouteSummary,
  } from '$lib/api';
  import AddRouteModal from '$lib/components/AddRouteModal.svelte';
  import FleetCellDrawer from '$lib/components/FleetCellDrawer.svelte';
  import FleetTopologyGraph from '$lib/components/FleetTopologyGraph.svelte';
  import RouteDrawer from '$lib/components/RouteDrawer.svelte';
  import RouteSwitch from '$lib/components/RouteSwitch.svelte';
  import TopologyGraph from '$lib/components/TopologyGraph.svelte';

  type Tab = 'topology' | 'routes' | 'audit';
  type FleetTab = 'topology' | 'cells';
  type ThemePref = 'system' | 'light' | 'dark';

  let activeTab = $state<Tab>('topology');
  let activeFleetTab = $state<FleetTab>('topology');
  let themePref = $state<ThemePref>('system');

  let status = $state<CellStatusResponse | null>(null);
  let isFleet = $derived(status?.mode === 'fleet');
  let fleet = $state<FleetSnapshot | null>(null);
  let fleetFilter = $state('');
  let fleetDriverFilter = $state('');
  let selectedCellName = $state<string | null>(null);
  let selectedCell = $derived(fleet?.cells.find((c) => c.name === selectedCellName) ?? null);
  let filteredFleetCells = $derived.by(() => {
    const list = fleet?.cells ?? [];
    const q = fleetFilter.trim().toLowerCase();
    return list.filter((c) => {
      if (fleetDriverFilter && c.driver !== fleetDriverFilter) return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.driver.toLowerCase().includes(q) ||
        (c.overlayNetwork ?? '').toLowerCase().includes(q) ||
        (c.namespace ?? '').toLowerCase().includes(q)
      );
    });
  });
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
      const st = await api.status();
      if (seq !== refreshSeq) return;
      status = st;
      if (st.mode === 'fleet') {
        const fl = await api.fleet();
        if (seq !== refreshSeq) return;
        fleet = fl;
        routes = [];
        events = [];
        errorMsg = null;
        return;
      }
      const [rt, au] = await Promise.all([api.routes(), api.audit()]);
      if (seq !== refreshSeq) return;
      fleet = null;
      routes = rt.routes ?? [];
      events = au.events ?? [];
      errorMsg = null;
    } catch (err) {
      if (seq !== refreshSeq) return;
      const msg = err instanceof Error ? err.message : String(err);
      errorMsg = msg;
      if (msg.includes('401') || msg.includes('403') || msg.toLowerCase().includes('unauthorized')) {
        status = null;
        fleet = null;
        routes = [];
        peers = [];
        events = [];
        selectedRouteName = null;
        selectedCellName = null;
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

{#snippet tabButton(id: Tab, label: string, count?: number)}
  <button
    type="button"
    onclick={() => (activeTab = id)}
    aria-pressed={activeTab === id}
    class="inline-flex h-7 items-center gap-1 rounded-md px-3 text-xs font-medium transition-colors {activeTab === id
      ? 'bg-white text-slate-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-100'
      : 'text-slate-600 hover:text-slate-900 dark:text-zinc-400 dark:hover:text-zinc-200'}"
  >
    {label}
    {#if count !== undefined}
      <span class="tabular-nums {activeTab === id ? 'text-slate-500 dark:text-zinc-400' : 'text-slate-400 dark:text-zinc-500'}">
        ({count})
      </span>
    {/if}
  </button>
{/snippet}

<div class="flex min-h-screen flex-col">
  <!-- Header -->
  <header class="sticky top-0 z-20 border-b border-slate-200 bg-white/85 backdrop-blur dark:border-zinc-800 dark:bg-zinc-900/85">
    <div class="mx-auto flex h-14 max-w-6xl items-center justify-between gap-3 px-4 sm:px-6">
      <div class="flex min-w-0 items-center gap-2.5">
        <svg viewBox="0 0 100 100" class="h-5 w-5 shrink-0 text-sky-700 dark:text-sky-400" aria-hidden="true">
          <path fill="currentColor" d="M20 12H56C62.6 12 68 17.4 68 24V34H58V24C58 22.9 57.1 22 56 22H20C18.9 22 18 22.9 18 24V76C18 77.1 18.9 78 20 78H56C57.1 78 58 77.1 58 76V66H68V76C68 82.6 62.6 88 56 88H20C13.4 88 8 82.6 8 76V24C8 17.4 13.4 12 20 12Z" />
          <path fill="currentColor" d="M27 20H35V80H27V20Z" />
          <path fill="currentColor" d="M43 20H51V80H43V20Z" />
          <path fill="currentColor" d="M56 45H78L69 36L75 30L95 50L75 70L69 64L78 55H56V45Z" />
        </svg>
        <span class="text-[15px] font-semibold tracking-tight">Alcatraz</span>
        {#if status}
          <span class="chip chip-neutral rounded-full px-2" title="Cell">
            <span class="chip-dot {status.up ? 'bg-emerald-500' : 'bg-red-500'}"></span>{status.cell}
          </span>
        {/if}
      </div>

      <div class="flex shrink-0 items-center gap-2 text-xs">
        {#if status?.user}
          <span class="chip chip-sky hidden md:inline-flex" title={status.groups?.length ? `Groups: ${status.groups.join(', ')}` : 'Signed-in user'}>
            {status.user}
          </span>
        {/if}
        {#if status}
          <span class="hidden items-center gap-1.5 text-slate-500 lg:inline-flex dark:text-zinc-400" title="UI permission ceiling">
            {isFleet ? 'Mode' : 'Ceiling'}
            <span class="chip chip-neutral">{isFleet ? 'read-only' : status.uiMode}</span>
          </span>
        {/if}

        <span class="mx-1 hidden h-5 w-px bg-slate-200 sm:block dark:bg-zinc-800" aria-hidden="true"></span>

        <button
          type="button"
          onclick={cycleTheme}
          title="Theme: {themePref} (click to cycle)"
          aria-label="Theme: {themePref}"
          class="btn btn-secondary px-2.5"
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
          <button type="button" onclick={handleReload} class="btn btn-secondary hidden sm:inline-flex">Reload TLS</button>
        {/if}

        <button type="button" onclick={refresh} class="btn btn-primary">Refresh</button>
      </div>
    </div>
  </header>

  <main class="mx-auto w-full max-w-6xl flex-1 space-y-4 px-4 py-5 sm:px-6">
    {#if errorMsg}
      <div role="alert" class="rounded-xl border border-red-300 bg-red-50 px-4 py-2.5 text-sm text-red-800 dark:border-red-900 dark:bg-red-950/60 dark:text-red-300">
        {errorMsg}
      </div>
    {/if}
    {#if noticeMsg}
      <div role="status" class="rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-2.5 text-sm text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/60 dark:text-emerald-300">
        {noticeMsg}
      </div>
    {/if}

    {#if isFleet}
      <!-- Fleet status strip -->
      <section
        aria-label="Fleet status"
        class="grid grid-cols-2 overflow-hidden rounded-xl border border-slate-200 bg-white lg:grid-cols-4 dark:border-zinc-800 dark:bg-zinc-900"
      >
        <div class="flex h-11 items-center justify-between border-b border-r border-slate-200 px-4 lg:border-b-0 dark:border-zinc-800">
          <span class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">Cells Online</span>
          <span class="font-mono text-xs font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
            {fleet?.totals.cellsUp ?? 0} / {fleet?.totals.cells ?? 0}
          </span>
        </div>
        <div class="flex h-11 items-center justify-between border-b border-slate-200 px-4 lg:border-b-0 lg:border-r dark:border-zinc-800">
          <span class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">Active Routes</span>
          <span class="font-mono text-xs font-semibold tabular-nums">
            {fleet?.totals.routesActive ?? 0} / {fleet?.totals.routesTotal ?? 0}
          </span>
        </div>
        <div class="flex h-11 items-center justify-between border-r border-slate-200 px-4 dark:border-zinc-800">
          <span class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">Overlay Peers</span>
          <span class="font-mono text-xs font-semibold tabular-nums">{fleet?.totals.peers ?? 0}</span>
        </div>
        <div class="flex h-11 items-center justify-between px-4">
          <span class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">Requests</span>
          <span class="font-mono text-xs font-semibold tabular-nums">
            {fleet?.totals.totalConns ?? 0}
            {#if (fleet?.totals.totalErrors ?? 0) > 0}
              <span class="ml-1 text-red-600 dark:text-red-400">({fleet?.totals.totalErrors} err)</span>
            {/if}
          </span>
        </div>
      </section>

      <!-- Fleet Tabs -->
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="inline-flex h-9 items-center rounded-lg border border-slate-200 bg-slate-100/80 p-1 dark:border-zinc-800 dark:bg-zinc-900">
          <button
            type="button"
            onclick={() => (activeFleetTab = 'topology')}
            aria-pressed={activeFleetTab === 'topology'}
            class="inline-flex h-7 items-center gap-1 rounded-md px-3 text-xs font-medium transition-colors {activeFleetTab === 'topology'
              ? 'bg-white text-slate-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-100'
              : 'text-slate-600 hover:text-slate-900 dark:text-zinc-400 dark:hover:text-zinc-200'}"
          >
            Fleet Topology
          </button>
          <button
            type="button"
            onclick={() => (activeFleetTab = 'cells')}
            aria-pressed={activeFleetTab === 'cells'}
            class="inline-flex h-7 items-center gap-1 rounded-md px-3 text-xs font-medium transition-colors {activeFleetTab === 'cells'
              ? 'bg-white text-slate-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-100'
              : 'text-slate-600 hover:text-slate-900 dark:text-zinc-400 dark:hover:text-zinc-200'}"
          >
            Cells
            <span class="tabular-nums text-slate-400 dark:text-zinc-500">({fleet?.cells.length ?? 0})</span>
          </button>
        </div>
      </div>

      {#if activeFleetTab === 'topology'}
        <section class="rounded-2xl border border-slate-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900">
          <FleetTopologyGraph
            cells={fleet?.cells ?? []}
            selectedCell={selectedCellName}
            onselect={(c) => (selectedCellName = c.name)}
          />
        </section>
      {:else}
        <section class="overflow-hidden rounded-2xl border border-slate-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
          <div class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3 dark:border-zinc-800">
            <h2 class="font-mono text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-400">
              Fleet Cells
            </h2>
            <div class="flex flex-wrap items-center gap-2">
              <select
                bind:value={fleetDriverFilter}
                aria-label="Filter by driver"
                class="h-8 rounded-lg border border-slate-300 bg-white px-2.5 font-mono text-xs focus:border-sky-600 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950"
              >
                <option value="">All drivers</option>
                <option value="tailscale">tailscale</option>
                <option value="wireguard">wireguard</option>
                <option value="netbird">netbird</option>
              </select>
              <input
                bind:value={fleetFilter}
                placeholder="Filter cells or networks..."
                class="h-8 w-56 rounded-lg border border-slate-300 bg-white px-3 text-xs focus:border-sky-600 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950"
              />
            </div>
          </div>
          <div class="overflow-x-auto">
            <table class="w-full text-left text-sm">
              <thead class="border-b border-slate-200 bg-slate-50/70 text-xs text-slate-500 dark:border-zinc-800 dark:bg-zinc-950/50 dark:text-zinc-400">
                <tr>
                  <th class="px-4 py-2.5 font-medium">Cell</th>
                  <th class="px-4 py-2.5 font-medium">Driver / Network</th>
                  <th class="px-4 py-2.5 font-medium">Role</th>
                  <th class="px-4 py-2.5 font-medium">Routes</th>
                  <th class="px-4 py-2.5 font-medium">Peers</th>
                  <th class="px-4 py-2.5 text-right font-medium">UI</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-slate-200 dark:divide-zinc-800">
                {#each filteredFleetCells as cell (cell.name)}
                  <tr
                    tabindex="0"
                    onclick={() => (selectedCellName = cell.name)}
                    onkeydown={(e) => {
                      if ((e.target as HTMLElement)?.closest('a')) return;
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        selectedCellName = cell.name;
                      }
                    }}
                    class="cursor-pointer transition-colors hover:bg-slate-50 dark:hover:bg-zinc-800/50"
                  >
                    <td class="whitespace-nowrap px-4 py-3 font-mono text-xs font-semibold">
                      <span class="inline-flex items-center gap-2">
                        <span class="h-2 w-2 rounded-full {cell.up ? 'bg-emerald-500' : 'bg-red-500'}"></span>
                        {cell.name}
                      </span>
                    </td>
                    <td class="whitespace-nowrap px-4 py-3 font-mono text-xs">
                      <span class="chip chip-neutral">{cell.driver}</span>
                      {#if cell.overlayNetwork && cell.overlayNetwork !== cell.driver}
                        <span class="ml-1.5 text-slate-500 dark:text-zinc-400">{cell.overlayNetwork}</span>
                      {/if}
                    </td>
                    <td class="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-500 dark:text-zinc-400">
                      {cell.role || 'dialer'}
                    </td>
                    <td class="whitespace-nowrap px-4 py-3 font-mono text-xs tabular-nums">
                      {cell.routesActive}/{cell.routesTotal}
                      {#if cell.unreachableRoutes > 0}
                        <span class="chip chip-red ml-1">{cell.unreachableRoutes} down</span>
                      {/if}
                    </td>
                    <td class="whitespace-nowrap px-4 py-3 font-mono text-xs tabular-nums">{cell.peers}</td>
                    <td class="whitespace-nowrap px-4 py-3 text-right">
                      {#if cell.uiUrl}
                        <a
                          href={cell.uiUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          onclick={(e) => e.stopPropagation()}
                          class="btn btn-secondary h-7 px-2.5 text-[11px]"
                        >
                          Open ↗
                        </a>
                      {:else}
                        <span class="text-xs text-slate-400 dark:text-zinc-500">—</span>
                      {/if}
                    </td>
                  </tr>
                {:else}
                  <tr>
                    <td colspan="6" class="px-4 py-8 text-center text-xs text-slate-500 dark:text-zinc-400">
                      {(fleet?.cells.length ?? 0) === 0 ? 'No cells discovered yet.' : 'No matching cells.'}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        </section>
      {/if}
    {:else}
    <!-- Cell status strip -->
    <section
      aria-label="Cell status"
      class="grid grid-cols-2 overflow-hidden rounded-xl border border-slate-200 bg-white lg:grid-cols-4 dark:border-zinc-800 dark:bg-zinc-900"
    >
      <div class="flex h-11 items-center justify-between gap-3 border-slate-200 px-4 dark:border-zinc-800 border-r border-b lg:border-b-0">
        <span class="trim-cap text-xs text-slate-500 dark:text-zinc-400">Driver</span>
        <span class="trim-cap font-mono text-[13px] font-semibold whitespace-nowrap">{status?.driver ?? (loading ? '…' : '–')}</span>
      </div>
      <div class="flex h-11 items-center justify-between gap-3 border-slate-200 px-4 dark:border-zinc-800 border-b lg:border-r lg:border-b-0">
        <span class="trim-cap text-xs text-slate-500 dark:text-zinc-400">Status</span>
        <span class="trim-cap text-[13px] font-semibold whitespace-nowrap {status?.up ? 'text-emerald-700 dark:text-emerald-400' : status ? 'text-red-600 dark:text-red-400' : 'text-slate-400'}">
          <span class="status-dot {status?.up ? 'bg-emerald-500' : status ? 'bg-red-500' : 'bg-slate-300 dark:bg-zinc-600'}"></span>
          {status ? (status.up ? 'Connected' : 'Down') : '…'}
        </span>
      </div>
      <div class="flex h-11 items-center justify-between gap-3 border-slate-200 px-4 dark:border-zinc-800 border-r">
        <span class="trim-cap text-xs text-slate-500 dark:text-zinc-400">Overlay peers</span>
        <span class="trim-cap font-mono text-[13px] font-semibold whitespace-nowrap tabular-nums">{status?.peers ?? '–'}</span>
      </div>
      <div class="flex h-11 items-center justify-between gap-3 border-slate-200 px-4 dark:border-zinc-800">
        <span class="trim-cap text-xs text-slate-500 dark:text-zinc-400">Active routes</span>
        <span class="trim-cap font-mono text-[13px] font-semibold whitespace-nowrap tabular-nums">
          {enabledRoutesCount}<span class="font-normal text-slate-400 dark:text-zinc-500">&nbsp;/&nbsp;{routes.length}</span>
        </span>
      </div>
    </section>

    <!-- View tabs + primary action -->
    <div class="flex flex-wrap items-center justify-between gap-3 pt-1">
      <nav
        class="inline-flex h-9 items-center gap-0.5 rounded-lg border border-slate-200 bg-slate-100 p-[3px] dark:border-zinc-800 dark:bg-zinc-900"
        aria-label="Dashboard views"
      >
        {@render tabButton('topology', 'Topology')}
        {@render tabButton('routes', 'Routes', routes.length)}
        {@render tabButton('audit', 'Audit', events.length)}
      </nav>

      {#if canManageRoutes}
        <button type="button" onclick={() => (showAddModal = true)} class="btn btn-lg btn-primary">
          <svg class="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true">
            <path d="M12 5v14M5 12h14" stroke-linecap="round" />
          </svg>
          Add Route
        </button>
      {/if}
    </div>

    <!-- TOPOLOGY TAB -->
    {#if activeTab === 'topology'}
      <section class="rounded-2xl border border-slate-200 bg-white p-3 sm:p-4 dark:border-zinc-800 dark:bg-zinc-900">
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
      <section class="overflow-hidden rounded-2xl border border-slate-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
        <div class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3 dark:border-zinc-800">
          <h2 class="section-label">Proxy routes</h2>
          <input
            bind:value={routeFilter}
            type="search"
            aria-label="Filter routes"
            placeholder="Filter by name, port, upstream…"
            class="field field-sm w-full font-sans sm:w-64"
          />
        </div>

        <!-- Desktop table -->
        <div class="hidden overflow-x-auto md:block">
          <table class="w-full text-left text-xs">
            <thead class="border-b border-slate-200 bg-slate-50/70 text-[11px] text-slate-500 dark:border-zinc-800 dark:bg-zinc-950/30 dark:text-zinc-400">
              <tr>
                <th class="h-9 px-4 font-medium">Route</th>
                <th class="h-9 px-4 font-medium">Listen</th>
                <th class="h-9 px-4 font-medium">Upstream</th>
                <th class="h-9 px-4 font-medium">Auth</th>
                <th class="h-9 px-4 font-medium">Origin</th>
                <th class="h-9 px-4 text-right font-medium">Active</th>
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
                  class="cursor-pointer align-middle transition-colors outline-none hover:bg-slate-50 focus-visible:bg-sky-50/60 dark:hover:bg-zinc-800/50 dark:focus-visible:bg-sky-950/30"
                >
                  <td class="px-4 py-3 font-mono font-semibold whitespace-nowrap">
                    <span class="inline-flex items-center gap-2">
                      <span
                        class="h-2 w-2 shrink-0 rounded-full {!route.enabled
                          ? 'bg-slate-300 dark:bg-zinc-600'
                          : route.reachable === false
                            ? 'bg-red-500'
                            : route.reachable === true
                              ? 'bg-emerald-500'
                              : 'bg-slate-300 dark:bg-zinc-600'}"
                        title={!route.enabled
                          ? 'Disabled'
                          : route.reachable === false
                            ? route.probeError || 'Upstream unreachable'
                            : route.reachable === true
                              ? 'Upstream reachable'
                              : 'Reachability unknown'}
                      ></span>
                      {route.name}
                    </span>
                  </td>
                  <td class="px-4 py-3 font-mono whitespace-nowrap tabular-nums">{route.protocol}:{route.port}</td>
                  <td class="px-4 py-3 font-mono text-slate-600 dark:text-zinc-300">
                    <div class="whitespace-nowrap">{route.upstream}</div>
                    {#if route.stats}
                      <div class="mt-0.5 text-[10px] whitespace-nowrap text-slate-400 tabular-nums dark:text-zinc-500">
                        {route.stats.totalConns.toLocaleString()} reqs, {route.stats.errors.toLocaleString()} errors
                      </div>
                    {/if}
                  </td>
                  <td class="px-4 py-3 font-mono text-slate-500 dark:text-zinc-400">
                    <span class="inline-flex items-center gap-1.5 whitespace-nowrap">
                      {route.authMode || 'none'}
                      {#if route.crowdsec}
                        <span class="chip chip-sky">crowdsec</span>
                      {/if}
                    </span>
                  </td>
                  <td class="px-4 py-3">
                    <span class="chip chip-neutral rounded-full">{route.source}</span>
                  </td>
                  <td class="px-4 py-3 text-right">
                    <div class="inline-flex items-center justify-end">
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
                  <td colspan="6" class="px-4 py-10 text-center text-xs text-slate-500 dark:text-zinc-400">
                    {routes.length === 0 ? 'No routes configured yet.' : 'No routes match this filter.'}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>

        <!-- Mobile route cards -->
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
              class="flex items-center justify-between gap-3 px-4 py-3.5"
            >
              <div class="min-w-0 flex-1">
                <div class="flex items-center gap-2">
                  <span class="truncate font-mono text-xs font-semibold">{route.name}</span>
                  <span class="chip chip-neutral">{route.protocol}</span>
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
            <div class="p-6 text-center text-xs text-slate-500 dark:text-zinc-400">
              {routes.length === 0 ? 'No routes configured yet.' : 'No routes match this filter.'}
            </div>
          {/each}
        </div>
      </section>
    {/if}

    <!-- AUDIT LOG TAB -->
    {#if activeTab === 'audit'}
      <section class="overflow-hidden rounded-2xl border border-slate-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
        <div class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3 dark:border-zinc-800">
          <h2 class="section-label">Audit log</h2>
          <div class="grid w-full grid-cols-2 gap-2 sm:flex sm:w-auto sm:items-center">
            <select bind:value={auditRouteFilter} aria-label="Filter by route" class="field field-sm field-select sm:w-40">
              <option value="">All routes</option>
              {#each routes as r (r.name)}
                <option value={r.name}>{r.name}</option>
              {/each}
            </select>
            <input
              bind:value={auditStatusFilter}
              aria-label="Filter by status code"
              inputmode="numeric"
              placeholder="Status code"
              class="field field-sm sm:w-28"
            />
            <input
              bind:value={auditFilter}
              type="search"
              aria-label="Search audit events"
              placeholder="Search source or identity…"
              class="field field-sm col-span-2 font-sans sm:w-60"
            />
          </div>
        </div>

        <!-- Desktop audit table -->
        <div class="hidden overflow-x-auto md:block">
          <table class="w-full text-left font-mono text-xs">
            <thead class="border-b border-slate-200 bg-slate-50/70 font-sans text-[11px] text-slate-500 dark:border-zinc-800 dark:bg-zinc-950/30 dark:text-zinc-400">
              <tr>
                <th class="h-9 px-4 font-medium">Timestamp</th>
                <th class="h-9 px-4 font-medium">Route</th>
                <th class="h-9 px-4 font-medium">Source</th>
                <th class="h-9 px-4 font-medium">Identity</th>
                <th class="h-9 px-4 text-right font-medium">Bytes in / out</th>
                <th class="h-9 px-4 text-right font-medium">Result</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-200 dark:divide-zinc-800">
              {#each filteredEvents as ev, idx (`${ev.timestamp}-${idx}`)}
                <tr class="align-middle">
                  <td class="px-4 py-2.5 whitespace-nowrap text-slate-500 tabular-nums dark:text-zinc-400">{ev.timestamp}</td>
                  <td class="px-4 py-2.5 font-medium whitespace-nowrap">{ev.route}</td>
                  <td class="px-4 py-2.5 whitespace-nowrap tabular-nums">{ev.source}</td>
                  <td class="max-w-56 truncate px-4 py-2.5 {ev.identity ? '' : 'text-slate-400 dark:text-zinc-600'}">{ev.identity || '—'}</td>
                  <td class="px-4 py-2.5 text-right whitespace-nowrap tabular-nums">
                    {ev.bytesIn.toLocaleString()} <span class="text-slate-400 dark:text-zinc-600">/</span> {ev.bytesOut.toLocaleString()}
                  </td>
                  <td class="px-4 py-2.5 text-right">
                    <span class="chip {ev.closeReason === 'ok' || ev.closeReason === 'closed' ? 'chip-emerald' : 'chip-red'}">
                      {ev.status || ev.closeReason || '-'}
                    </span>
                  </td>
                </tr>
              {:else}
                <tr>
                  <td colspan="6" class="px-4 py-10 text-center font-sans text-xs text-slate-500 dark:text-zinc-400">
                    {events.length === 0 ? 'No audit events recorded yet.' : 'No events match these filters.'}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>

        <!-- Mobile audit cards -->
        <div class="divide-y divide-slate-200 md:hidden dark:divide-zinc-800">
          {#each filteredEvents as ev, idx (`${ev.timestamp}-${idx}`)}
            <div class="space-y-1 px-4 py-3 text-xs">
              <div class="flex items-center justify-between gap-2">
                <span class="font-mono font-semibold">{ev.route}</span>
                <span class="chip {ev.closeReason === 'ok' || ev.closeReason === 'closed' ? 'chip-emerald' : 'chip-red'}">
                  {ev.status || ev.closeReason || '-'}
                </span>
              </div>
              <div class="flex items-center justify-between gap-2 font-mono text-[11px] text-slate-500 dark:text-zinc-400">
                <span class="truncate">{ev.source}</span>
                <span class="shrink-0 tabular-nums">{ev.bytesIn}B / {ev.bytesOut}B</span>
              </div>
              <div class="flex items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-zinc-400">
                <span class="truncate">{ev.identity || 'anonymous'}</span>
                <span class="shrink-0 font-mono tabular-nums">{ev.timestamp}</span>
              </div>
            </div>
          {:else}
            <div class="p-6 text-center text-xs text-slate-500 dark:text-zinc-400">
              {events.length === 0 ? 'No audit events recorded yet.' : 'No events match these filters.'}
            </div>
          {/each}
        </div>
      </section>
    {/if}
    {/if}
  </main>
</div>

<FleetCellDrawer
  cell={selectedCell}
  onclose={() => (selectedCellName = null)}
/>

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
