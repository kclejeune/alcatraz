<script lang="ts">
  import FleetStatus from "../lib/components/FleetStatus.svelte";
  import Lifecycle from "../lib/components/Lifecycle.svelte";
  import { onMount, type Snippet } from "svelte";
  import {
    api,
    hasCeiling,
    isAuthError,
    type AuditEvent,
    type CellStatusResponse,
    type FleetSnapshot,
    type NewRouteInput,
    type PeerInfo,
    type RouteSummary,
  } from "../lib/api";
  import AddRouteModal from "../lib/components/AddRouteModal.svelte";
  import FleetCellDrawer from "../lib/components/FleetCellDrawer.svelte";
  import FleetTopologyGraph from "../lib/components/FleetTopologyGraph.svelte";
  import RouteDrawer from "../lib/components/RouteDrawer.svelte";
  import RouteOverrides from "../lib/components/RouteOverrides.svelte";
  import RouteSwitch from "../lib/components/RouteSwitch.svelte";
  import TopologyGraph from "../lib/components/TopologyGraph.svelte";
  import {
    HEALTH_STYLE,
    auditLabel,
    auditOk,
    cellKey,
    errorMessage,
    matchesQuery,
    onActivateKey,
    routeHealth,
    safeExternalURL,
  } from "../lib/util";

  type Tab = "topology" | "routes" | "audit";
  type FleetTab = "topology" | "cells";
  type ThemePref = "system" | "light" | "dark";

  let activeTab = $state<Tab>("topology");
  let activeFleetTab = $state<FleetTab>("topology");
  let themePref = $state<ThemePref>("system");

  let status = $state<CellStatusResponse | null>(null);
  let isFleet = $derived(status?.mode === "fleet");
  let fleet = $state<FleetSnapshot | null>(null);
  let fleetFilter = $state("");
  let fleetDriverFilter = $state("");
  let selectedCellName = $state<string | null>(null);
  let selectedCell = $derived(fleet?.cells.find((c) => cellKey(c) === selectedCellName) ?? null);
  let filteredFleetCells = $derived.by(() => {
    const list = fleet?.cells ?? [];
    const q = fleetFilter.trim().toLowerCase();
    return list.filter(
      (c) =>
        (!fleetDriverFilter || c.driver === fleetDriverFilter) &&
        (!q || matchesQuery(q, c.name, c.driver, c.overlayNetwork, c.namespace)),
    );
  });
  let routes = $state<RouteSummary[]>([]);
  let peers = $state<PeerInfo[]>([]);
  let events = $state<AuditEvent[]>([]);
  let errorMsg = $state<string | null>(null);
  let mutationError = $state<string | null>(null);
  let noticeMsg = $state<string | null>(null);
  let loading = $state(true);

  let routeFilter = $state("");
  let auditFilter = $state("");
  let auditRouteFilter = $state("");
  let auditStatusFilter = $state("");
  let selectedRouteName = $state<string | null>(null);
  let showAddModal = $state(false);
  let editingRoute = $state<RouteSummary | null>(null);

  let canToggle = $derived(hasCeiling(status?.uiMode, "toggle"));
  let canManageRoutes = $derived(status?.canCreateRoute ?? hasCeiling(status?.uiMode, "routes"));
  let canReload = $derived(status?.canReload ?? hasCeiling(status?.uiMode, "networks"));

  let enabledRoutesCount = $derived(routes.filter((r) => r.enabled).length);
  let selectedRoute = $derived(routes.find((r) => r.name === selectedRouteName) ?? null);

  let filteredRoutes = $derived.by(() => {
    const q = routeFilter.trim().toLowerCase();
    if (!q) return routes;
    return routes.filter((r) => matchesQuery(q, r.name, r.protocol, r.upstream, r.port));
  });
  let routesEmptyMsg = $derived(
    routes.length === 0 ? "No routes configured yet." : "No routes match this filter.",
  );

  let filteredEvents = $derived.by(() => {
    const q = auditFilter.trim().toLowerCase();
    const st = auditStatusFilter.trim();
    return [...events].reverse().filter((ev) => {
      if (auditRouteFilter && ev.route !== auditRouteFilter) return false;
      if (st && String(ev.status || "") !== st) return false;
      return (
        !q ||
        matchesQuery(q, auditLabel(ev), ev.source, ev.identity, ev.closeReason, ev.status || "")
      );
    });
  });
  let eventsEmptyMsg = $derived(
    events.length === 0 ? "No audit events recorded yet." : "No events match these filters.",
  );

  function applyTheme(pref: ThemePref) {
    const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    const isDark = pref === "dark" || (pref === "system" && prefersDark);
    document.documentElement.classList.toggle("dark", isDark);
  }

  function cycleTheme() {
    const order: ThemePref[] = ["system", "light", "dark"];
    const next = order[(order.indexOf(themePref) + 1) % order.length];
    themePref = next;
    try {
      localStorage.setItem("alcatraz-theme", next);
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

  /** Open the add/edit modal; peers are only fetched when the modal is about to show. */
  function openRouteModal(route: RouteSummary | null = null) {
    editingRoute = route;
    showAddModal = true;
    if (canManageRoutes) void loadPeers();
  }

  function openRoute(name: string) {
    selectedRouteName = name;
    void refresh();
  }

  async function refresh() {
    const seq = ++refreshSeq;
    try {
      const st = await api.status();
      if (seq !== refreshSeq) return;
      status = st;
      if (st.mode === "fleet") {
        const fl = await api.fleet();
        if (seq !== refreshSeq) return;
        fleet = fl;
        routes = [];
        events = [];
        errorMsg = null;
        return;
      }
      const showHistory = activeTab === "audit" || selectedRouteName !== null;
      const [rt, au] = await Promise.allSettled([
        api.routes(),
        showHistory ? api.audit() : Promise.resolve(null),
      ]);
      if (seq !== refreshSeq) return;
      fleet = null;
      if (rt.status === "fulfilled") routes = rt.value.routes ?? [];
      if (au.status === "fulfilled" && au.value) events = au.value.events ?? [];
      for (const result of [rt, au]) {
        if (result.status === "rejected" && isAuthError(result.reason)) throw result.reason;
      }
      errorMsg =
        rt.status === "rejected"
          ? "Route refresh failed. Showing last known data."
          : au.status === "rejected"
            ? "Audit refresh failed. Showing last known data."
            : null;
    } catch (err) {
      if (seq !== refreshSeq) return;
      errorMsg = errorMessage(err);
      if (isAuthError(err)) {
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

  /**
   * Run a mutation: clear the notice, show the returned notice on success (then
   * refresh), or surface the error. `rethrow` lets the
   * modal keep itself open and show the error inline.
   */
  async function act(fn: () => Promise<string>, { rethrow = false } = {}) {
    mutationError = null;
    noticeMsg = null;
    try {
      noticeMsg = await fn();
    } catch (err) {
      mutationError = errorMessage(err);
      if (rethrow) throw err;
      return;
    }
    await refresh();
  }

  async function changeOverride(name: string, reset: boolean) {
    if (Object.hasOwn(pendingToggles, name)) return;
    pendingToggles[name] = true;
    try {
      await act(async () => {
        if (reset) {
          await api.resetRoute(name);
          return "Restored declared state.";
        }
        const res = await api.toggleRoute(name);
        return `Route "${res.route}" ${res.enabled ? "enabled" : "disabled"}.`;
      });
    } finally {
      delete pendingToggles[name];
    }
  }

  const handleToggle = (name: string) => changeOverride(name, false);
  const handleReset = (name: string) => changeOverride(name, true);

  const handleSaveRoute = (input: NewRouteInput, isEdit: boolean) =>
    act(
      async () => {
        if (isEdit) await api.updateRoute(input.name, input);
        else await api.addRoute(input);
        editingRoute = null;
        return `${isEdit ? "Updated" : "Added"} dynamic route "${input.name}".`;
      },
      { rethrow: true },
    );

  const handleDeleteRoute = (name: string) =>
    act(async () => {
      await api.deleteRoute(name);
      if (selectedRouteName === name) selectedRouteName = null;
      return `Deleted dynamic route "${name}".`;
    });

  async function handleReload() {
    mutationError = null;
    noticeMsg = null;
    try {
      await api.reloadTLS();
      noticeMsg = "Reloaded declarative config and TLS certificates.";
    } catch (err) {
      // A certificate error can follow a successful manifest commit.
      await refresh();
      mutationError = errorMessage(err);
      return;
    }
    await refresh();
  }

  onMount(() => {
    try {
      const saved = localStorage.getItem("alcatraz-theme");
      if (saved === "light" || saved === "dark" || saved === "system") {
        themePref = saved;
      }
    } catch {
      // ignore
    }
    applyTheme(themePref);

    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onSchemeChange = () => {
      if (themePref === "system") applyTheme("system");
    };
    mq.addEventListener("change", onSchemeChange);

    // Chain polls so a slow server never has overlapping refreshes in flight.
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const poll = async () => {
      await refresh();
      if (!stopped) timer = setTimeout(poll, 5000);
    };
    void poll();
    return () => {
      stopped = true;
      clearTimeout(timer);
      mq.removeEventListener("change", onSchemeChange);
    };
  });
</script>

{#snippet tabButton(active: boolean, onselect: () => void, label: string, count?: number)}
  <button
    type="button"
    onclick={onselect}
    aria-pressed={active}
    class="inline-flex h-7 items-center gap-1 rounded-md px-3 text-xs font-medium transition-colors {active
      ? 'bg-white text-slate-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-100'
      : 'text-slate-600 hover:text-slate-900 dark:text-zinc-400 dark:hover:text-zinc-200'}"
  >
    {label}
    {#if count !== undefined}
      <span
        class="tabular-nums {active
          ? 'text-slate-500 dark:text-zinc-400'
          : 'text-slate-400 dark:text-zinc-500'}"
      >
        ({count})
      </span>
    {/if}
  </button>
{/snippet}

{#snippet tabBar(label: string, tabs: Snippet)}
  <nav
    class="inline-flex h-9 items-center gap-0.5 rounded-lg border border-slate-200 bg-slate-100 p-[3px] dark:border-zinc-800 dark:bg-zinc-900"
    aria-label={label}
  >
    {@render tabs()}
  </nav>
{/snippet}

<div class="flex min-h-screen flex-col">
  <!-- Header -->
  <header
    class="sticky top-0 z-20 border-b border-slate-200 bg-white/85 backdrop-blur dark:border-zinc-800 dark:bg-zinc-900/85"
  >
    <div class="mx-auto flex h-14 max-w-6xl items-center justify-between gap-3 px-4 sm:px-6">
      <div class="flex min-w-0 items-center gap-2.5">
        <svg
          viewBox="0 0 100 100"
          class="h-5 w-5 shrink-0 text-sky-700 dark:text-sky-400"
          aria-hidden="true"
        >
          <path
            fill="currentColor"
            d="M20 12H56C62.6 12 68 17.4 68 24V34H58V24C58 22.9 57.1 22 56 22H20C18.9 22 18 22.9 18 24V76C18 77.1 18.9 78 20 78H56C57.1 78 58 77.1 58 76V66H68V76C68 82.6 62.6 88 56 88H20C13.4 88 8 82.6 8 76V24C8 17.4 13.4 12 20 12Z"
          />
          <path fill="currentColor" d="M27 20H35V80H27V20Z" />
          <path fill="currentColor" d="M43 20H51V80H43V20Z" />
          <path fill="currentColor" d="M56 45H78L69 36L75 30L95 50L75 70L69 64L78 55H56V45Z" />
        </svg>
        <span class="text-[15px] font-semibold tracking-tight">Alcatraz</span>
        {#if status}
          <span class="chip chip-neutral rounded-full px-2" title="Cell">
            <span class="chip-dot {status.up ? 'bg-emerald-500' : 'bg-red-500'}"></span
            >{status.cell}
          </span>
        {/if}
      </div>

      <div class="flex shrink-0 items-center gap-2 text-xs">
        {#if status?.user}
          <span
            class="chip chip-sky hidden md:inline-flex"
            title={status.groups?.length ? `Groups: ${status.groups.join(", ")}` : "Signed-in user"}
          >
            {status.user}
          </span>
        {/if}
        {#if status}
          <span
            class="hidden items-center gap-1.5 text-slate-500 lg:inline-flex dark:text-zinc-400"
            title="UI permission ceiling"
          >
            {isFleet ? "Mode" : "Ceiling"}
            <span class="chip chip-neutral">{isFleet ? "read-only" : status.uiMode}</span>
          </span>
        {/if}

        <span
          class="mx-1 hidden h-5 w-px bg-slate-200 sm:block dark:bg-zinc-800"
          aria-hidden="true"
        ></span>

        <button
          type="button"
          onclick={cycleTheme}
          title="Theme: {themePref} (click to cycle)"
          aria-label="Theme: {themePref}"
          class="btn btn-secondary px-2.5"
        >
          {#if themePref === "dark"}
            <svg
              class="h-3.5 w-3.5"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
            >
              <path
                d="M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z"
                stroke-linecap="round"
                stroke-linejoin="round"
              />
            </svg>
          {:else if themePref === "light"}
            <svg
              class="h-3.5 w-3.5"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
            >
              <circle cx="12" cy="12" r="5" />
              <path
                d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"
                stroke-linecap="round"
              />
            </svg>
          {:else}
            <svg
              class="h-3.5 w-3.5"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
            >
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
            class="btn btn-secondary hidden sm:inline-flex"
          >
            Reload config and TLS
          </button>
        {/if}

        <button type="button" onclick={refresh} class="btn btn-primary">Refresh</button>
      </div>
    </div>
  </header>

  <main class="mx-auto w-full max-w-6xl flex-1 space-y-4 px-4 py-5 sm:px-6">
    {#if mutationError}
      <div
        role="alert"
        class="flex items-center justify-between rounded-xl border border-red-300 px-4 py-2 text-sm"
      >
        {mutationError}
        <button type="button" class="btn btn-secondary" onclick={() => (mutationError = null)}>
          Dismiss
        </button>
      </div>
    {/if}
    {#if errorMsg}
      <div
        role="alert"
        class="rounded-xl border border-red-300 bg-red-50 px-4 py-2.5 text-sm text-red-800 dark:border-red-900 dark:bg-red-950/60 dark:text-red-300"
      >
        {errorMsg}
      </div>
    {/if}
    {#if status && !isFleet}<Lifecycle {status} />{/if}
    {#if noticeMsg}
      <div
        role="status"
        class="rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-2.5 text-sm text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/60 dark:text-emerald-300"
      >
        {noticeMsg}
      </div>
    {/if}

    {#if isFleet}
      <FleetStatus {fleet} />
      <!-- Fleet Tabs -->
      {#snippet fleetTabs()}
        {@render tabButton(
          activeFleetTab === "topology",
          () => (activeFleetTab = "topology"),
          "Fleet Topology",
        )}
        {@render tabButton(
          activeFleetTab === "cells",
          () => (activeFleetTab = "cells"),
          "Cells",
          fleet?.cells.length ?? 0,
        )}
      {/snippet}
      <div class="flex flex-wrap items-center justify-between gap-2">
        {@render tabBar("Fleet views", fleetTabs)}
      </div>

      {#if activeFleetTab === "topology"}
        <section
          class="rounded-2xl border border-slate-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900"
        >
          <FleetTopologyGraph
            cells={fleet?.cells ?? []}
            selectedCell={selectedCellName}
            onselect={(c) => (selectedCellName = cellKey(c))}
          />
        </section>
      {:else}
        <section
          class="overflow-hidden rounded-2xl border border-slate-200 bg-white dark:border-zinc-800 dark:bg-zinc-900"
        >
          <div
            class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3 dark:border-zinc-800"
          >
            <h2 class="section-label">Fleet Cells</h2>
            <div class="flex flex-wrap items-center gap-2">
              <select
                bind:value={fleetDriverFilter}
                aria-label="Filter by driver"
                class="field field-sm field-select w-36"
              >
                <option value="">All drivers</option>
                <option value="tailscale">tailscale</option>
                <option value="wireguard">wireguard</option>
                <option value="netbird">netbird</option>
              </select>
              <input
                bind:value={fleetFilter}
                type="search"
                aria-label="Filter cells"
                placeholder="Filter cells or networks…"
                class="field field-sm w-56 font-sans"
              />
            </div>
          </div>
          <div class="overflow-x-auto">
            <table class="w-full text-left text-sm">
              <thead
                class="border-b border-slate-200 bg-slate-50/70 text-xs text-slate-500 dark:border-zinc-800 dark:bg-zinc-950/50 dark:text-zinc-400"
              >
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
                {#each filteredFleetCells as cell (cellKey(cell))}
                  {@const cid = cellKey(cell)}
                  {@const safeUrl = safeExternalURL(cell.uiUrl)}
                  <tr
                    tabindex="0"
                    onclick={() => (selectedCellName = cid)}
                    onkeydown={onActivateKey(() => (selectedCellName = cid), "a")}
                    class="cursor-pointer transition-colors hover:bg-slate-50 dark:hover:bg-zinc-800/50"
                  >
                    <td class="whitespace-nowrap px-4 py-3 font-mono text-xs font-semibold">
                      <span class="inline-flex items-center gap-2">
                        <span
                          class="h-2 w-2 rounded-full {cell.up ? 'bg-emerald-500' : 'bg-red-500'}"
                        ></span>
                        {cell.name}
                        {#if cell.phase}<span class="chip chip-neutral">{cell.phase}</span>{/if}
                      </span>
                    </td>
                    <td class="whitespace-nowrap px-4 py-3 font-mono text-xs">
                      <span class="chip chip-neutral">{cell.driver}</span>
                      {#if cell.overlayNetwork && cell.overlayNetwork !== cell.driver}
                        <span class="ml-1.5 text-slate-500 dark:text-zinc-400">
                          {cell.overlayNetwork}
                        </span>
                      {/if}
                    </td>
                    <td
                      class="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-500 dark:text-zinc-400"
                    >
                      {cell.role || "dialer"}
                    </td>
                    <td class="whitespace-nowrap px-4 py-3 font-mono text-xs tabular-nums">
                      {cell.routesConfigured ?? cell.routesActive}/{
                        cell.routesTotal
                      }{cell.configOnly ? " configured" : ""}
                      {#if cell.unreachableRoutes > 0}
                        <span class="chip chip-red ml-1">{cell.unreachableRoutes} down</span>
                      {/if}
                    </td>
                    <td class="whitespace-nowrap px-4 py-3 font-mono text-xs tabular-nums">
                      {cell.configOnly ? "–" : cell.peers}
                    </td>
                    <td class="whitespace-nowrap px-4 py-3 text-right">
                      {#if safeUrl}
                        <a
                          href={safeUrl}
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
                    <td
                      colspan="6"
                      class="px-4 py-8 text-center text-xs text-slate-500 dark:text-zinc-400"
                    >
                      {(fleet?.cells.length ?? 0) === 0
                        ? "No cells discovered yet."
                        : "No matching cells."}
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
        <div
          class="flex h-11 items-center justify-between gap-3 border-slate-200 px-4 dark:border-zinc-800 border-r border-b lg:border-b-0"
        >
          <span class="trim-cap text-xs text-slate-500 dark:text-zinc-400">Driver</span>
          <span class="trim-cap font-mono text-[13px] font-semibold whitespace-nowrap">
            {status?.driver ?? (loading ? "…" : "–")}
          </span>
        </div>
        <div
          class="flex h-11 items-center justify-between gap-3 border-slate-200 px-4 dark:border-zinc-800 border-b lg:border-r lg:border-b-0"
        >
          <span class="trim-cap text-xs text-slate-500 dark:text-zinc-400">Status</span>
          <span
            class="trim-cap text-[13px] font-semibold whitespace-nowrap {status?.up
              ? 'text-emerald-700 dark:text-emerald-400'
              : status
                ? 'text-red-600 dark:text-red-400'
                : 'text-slate-400'}"
          >
            <span
              class="status-dot {status?.up
                ? 'bg-emerald-500'
                : status
                  ? 'bg-red-500'
                  : 'bg-slate-300 dark:bg-zinc-600'}"
            ></span>
            {status ? (status.up ? "Connected" : "Down") : "…"}
          </span>
        </div>
        <div
          class="flex h-11 items-center justify-between gap-3 border-slate-200 px-4 dark:border-zinc-800 border-r"
        >
          <span class="trim-cap text-xs text-slate-500 dark:text-zinc-400">Overlay peers</span>
          <span class="trim-cap font-mono text-[13px] font-semibold whitespace-nowrap tabular-nums">
            {status?.peers ?? "–"}
          </span>
        </div>
        <div
          class="flex h-11 items-center justify-between gap-3 border-slate-200 px-4 dark:border-zinc-800"
        >
          <span class="trim-cap text-xs text-slate-500 dark:text-zinc-400">Active routes</span>
          <span class="trim-cap font-mono text-[13px] font-semibold whitespace-nowrap tabular-nums">
            {enabledRoutesCount}<span class="font-normal text-slate-400 dark:text-zinc-500">
              &nbsp;/&nbsp;{routes.length}
            </span>
          </span>
        </div>
      </section>

      <!-- View tabs + primary action -->
      <div class="flex flex-wrap items-center justify-between gap-3 pt-1">
        {#snippet cellTabs()}
          {@render tabButton(activeTab === "topology", () => (activeTab = "topology"), "Topology")}
          {@render tabButton(
            activeTab === "routes",
            () => (activeTab = "routes"),
            "Routes",
            routes.length,
          )}
          {@render tabButton(
            activeTab === "audit",
            () => {
              activeTab = "audit";
              void refresh();
            },
            "Audit",
            activeTab === "audit" ? events.length : undefined,
          )}
        {/snippet}
        {@render tabBar("Dashboard views", cellTabs)}

        {#if canManageRoutes}
          <button type="button" onclick={() => openRouteModal()} class="btn btn-lg btn-primary">
            <svg
              class="h-3.5 w-3.5"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2.5"
              aria-hidden="true"
            >
              <path d="M12 5v14M5 12h14" stroke-linecap="round" />
            </svg>
            Add Route
          </button>
        {/if}
      </div>

      <!-- TOPOLOGY TAB -->
      {#if activeTab === "topology"}
        <section
          class="rounded-2xl border border-slate-200 bg-white p-3 sm:p-4 dark:border-zinc-800 dark:bg-zinc-900"
        >
          <TopologyGraph
            {status}
            {routes}
            selectedRoute={selectedRouteName}
            {canToggle}
            onselect={(r) => openRoute(r.name)}
            ontoggle={handleToggle}
          />
        </section>
      {:else if activeTab === "routes"}
        <!-- ROUTES TAB -->
        <section
          class="overflow-hidden rounded-2xl border border-slate-200 bg-white dark:border-zinc-800 dark:bg-zinc-900"
        >
          <div
            class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3 dark:border-zinc-800"
          >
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
              <thead
                class="border-b border-slate-200 bg-slate-50/70 text-[11px] text-slate-500 dark:border-zinc-800 dark:bg-zinc-950/30 dark:text-zinc-400"
              >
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
                  {@const health = routeHealth(route)}
                  <tr
                    tabindex="0"
                    onclick={() => openRoute(route.name)}
                    onkeydown={onActivateKey(() => openRoute(route.name), "button")}
                    class="cursor-pointer align-middle transition-colors outline-none hover:bg-slate-50 focus-visible:bg-sky-50/60 dark:hover:bg-zinc-800/50 dark:focus-visible:bg-sky-950/30"
                  >
                    <td class="px-4 py-3 font-mono font-semibold whitespace-nowrap">
                      <span class="inline-flex items-center gap-2">
                        <span
                          class="h-2 w-2 shrink-0 rounded-full {HEALTH_STYLE[health].bg}"
                          title={
                            (health === "down" && route.probeError) || HEALTH_STYLE[health].label
                          }
                        ></span>
                        {route.name}
                      </span>
                    </td>
                    <td class="px-4 py-3 font-mono whitespace-nowrap tabular-nums">
                      {route.protocol}:{route.port}
                    </td>
                    <td class="px-4 py-3 font-mono text-slate-600 dark:text-zinc-300">
                      <div class="whitespace-nowrap">{route.upstream}</div>
                      {#if route.stats}
                        <div
                          class="mt-0.5 text-[10px] whitespace-nowrap text-slate-400 tabular-nums dark:text-zinc-500"
                        >
                          {route.stats.totalConns.toLocaleString()} reqs,
                          {route.stats.errors.toLocaleString()} errors
                        </div>
                      {/if}
                    </td>
                    <td class="px-4 py-3 font-mono text-slate-500 dark:text-zinc-400">
                      <span class="inline-flex items-center gap-1.5 whitespace-nowrap">
                        {route.authMode || "none"}
                        {#if route.crowdsec}
                          <span class="chip chip-sky">crowdsec</span>
                        {/if}
                      </span>
                    </td>
                    <td class="px-4 py-3">
                      <span class="chip chip-neutral rounded-full">{route.source}</span>
                      <RouteOverrides
                        {route}
                        onreset={handleReset}
                        pending={Boolean(pendingToggles[route.name])}
                      />
                    </td>
                    <td class="px-4 py-3 text-right">
                      <div class="inline-flex items-center justify-end">
                        <RouteSwitch
                          checked={route.enabled}
                          disabled={
                            !(route.canToggle ?? canToggle) || Boolean(pendingToggles[route.name])
                          }
                          label="Toggle route {route.name}"
                          ontoggle={() => handleToggle(route.name)}
                        />
                      </div>
                    </td>
                  </tr>
                {:else}
                  <tr>
                    <td
                      colspan="6"
                      class="px-4 py-10 text-center text-xs text-slate-500 dark:text-zinc-400"
                    >
                      {routesEmptyMsg}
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
                onclick={() => openRoute(route.name)}
                onkeydown={onActivateKey(() => openRoute(route.name), "button")}
                class="flex items-center justify-between gap-3 px-4 py-3.5"
              >
                <div class="min-w-0 flex-1">
                  <div class="flex items-center gap-2">
                    <span class="truncate font-mono text-xs font-semibold">{route.name}</span>
                    <span class="chip chip-neutral">{route.protocol}</span>
                  </div>
                  <div
                    class="mt-1 truncate font-mono text-[11px] text-slate-500 dark:text-zinc-400"
                  >
                    :{route.port} → {route.upstream}
                  </div>
                  <RouteOverrides
                    {route}
                    onreset={handleReset}
                    pending={Boolean(pendingToggles[route.name])}
                  />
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
                {routesEmptyMsg}
              </div>
            {/each}
          </div>
        </section>
      {:else}
        <!-- AUDIT LOG TAB -->
        <section
          class="overflow-hidden rounded-2xl border border-slate-200 bg-white dark:border-zinc-800 dark:bg-zinc-900"
        >
          <div
            class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3 dark:border-zinc-800"
          >
            <h2 class="section-label">Audit log</h2>
            <div class="grid w-full grid-cols-2 gap-2 sm:flex sm:w-auto sm:items-center">
              <select
                bind:value={auditRouteFilter}
                aria-label="Filter by route"
                class="field field-sm field-select sm:w-40"
              >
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
                placeholder="Search action, source or identity…"
                class="field field-sm col-span-2 font-sans sm:w-60"
              />
            </div>
          </div>

          <!-- Desktop audit table -->
          <div class="hidden overflow-x-auto md:block">
            <table class="w-full text-left font-mono text-xs">
              <thead
                class="border-b border-slate-200 bg-slate-50/70 font-sans text-[11px] text-slate-500 dark:border-zinc-800 dark:bg-zinc-950/30 dark:text-zinc-400"
              >
                <tr>
                  <th class="h-9 px-4 font-medium">Timestamp</th>
                  <th class="h-9 px-4 font-medium">Route or action</th>
                  <th class="h-9 px-4 font-medium">Source</th>
                  <th class="h-9 px-4 font-medium">Identity</th>
                  <th class="h-9 px-4 text-right font-medium">Bytes in / out</th>
                  <th class="h-9 px-4 text-right font-medium">Result</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-slate-200 dark:divide-zinc-800">
                {#each filteredEvents as ev}
                  <tr class="align-middle">
                    <td
                      class="px-4 py-2.5 whitespace-nowrap text-slate-500 tabular-nums dark:text-zinc-400"
                    >
                      {ev.timestamp}
                    </td>
                    <td class="px-4 py-2.5 font-medium whitespace-nowrap">{auditLabel(ev)}</td>
                    <td class="px-4 py-2.5 whitespace-nowrap tabular-nums">{ev.source}</td>
                    <td
                      class="max-w-56 truncate px-4 py-2.5 {ev.identity
                        ? ''
                        : 'text-slate-400 dark:text-zinc-600'}"
                    >
                      {ev.identity || "—"}
                    </td>
                    <td class="px-4 py-2.5 text-right whitespace-nowrap tabular-nums">
                      {ev.bytesIn.toLocaleString()}
                      <span class="text-slate-400 dark:text-zinc-600">/</span>
                      {ev.bytesOut.toLocaleString()}
                    </td>
                    <td class="px-4 py-2.5 text-right">
                      <span class="chip {auditOk(ev) ? 'chip-emerald' : 'chip-red'}">
                        {ev.status || ev.closeReason || "-"}
                      </span>
                    </td>
                  </tr>
                {:else}
                  <tr>
                    <td
                      colspan="6"
                      class="px-4 py-10 text-center font-sans text-xs text-slate-500 dark:text-zinc-400"
                    >
                      {eventsEmptyMsg}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>

          <!-- Mobile audit cards -->
          <div class="divide-y divide-slate-200 md:hidden dark:divide-zinc-800">
            {#each filteredEvents as ev}
              <div class="space-y-1 px-4 py-3 text-xs">
                <div class="flex items-center justify-between gap-2">
                  <span class="font-mono font-semibold">{auditLabel(ev)}</span>
                  <span class="chip {auditOk(ev) ? 'chip-emerald' : 'chip-red'}">
                    {ev.status || ev.closeReason || "-"}
                  </span>
                </div>
                <div
                  class="flex items-center justify-between gap-2 font-mono text-[11px] text-slate-500 dark:text-zinc-400"
                >
                  <span class="truncate">{ev.source}</span>
                  <span class="shrink-0 tabular-nums">{ev.bytesIn}B / {ev.bytesOut}B</span>
                </div>
                <div
                  class="flex items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-zinc-400"
                >
                  <span class="truncate">{ev.identity || "anonymous"}</span>
                  <span class="shrink-0 font-mono tabular-nums">{ev.timestamp}</span>
                </div>
              </div>
            {:else}
              <div class="p-6 text-center text-xs text-slate-500 dark:text-zinc-400">
                {eventsEmptyMsg}
              </div>
            {/each}
          </div>
        </section>
      {/if}
    {/if}
  </main>
</div>

<FleetCellDrawer cell={selectedCell} onclose={() => (selectedCellName = null)} />

<RouteDrawer
  route={selectedRoute}
  {events}
  {canToggle}
  {canManageRoutes}
  onclose={() => (selectedRouteName = null)}
  ontoggle={handleToggle}
  onreset={handleReset}
  pending={Boolean(selectedRoute && pendingToggles[selectedRoute.name])}
  onedit={openRouteModal}
  ondelete={handleDeleteRoute}
/>

<AddRouteModal
  open={showAddModal}
  editRoute={editingRoute}
  {peers}
  oidcClients={status?.oidcClients ?? []}
  trustedHeader={status?.dynamicTrustedHeader}
  onclose={() => {
    showAddModal = false;
    editingRoute = null;
  }}
  onsubmit={handleSaveRoute}
/>
