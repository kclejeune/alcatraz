<script lang="ts">
  import type { CellStatusResponse, RouteSummary } from '$lib/api';
  import RouteSwitch from './RouteSwitch.svelte';

  interface Props {
    status: CellStatusResponse | null;
    routes: RouteSummary[];
    selectedRoute: string | null;
    canToggle: boolean;
    onselect: (route: RouteSummary) => void;
    ontoggle: (name: string) => void;
  }

  let { status, routes, selectedRoute, canToggle, onselect, ontoggle }: Props = $props();

  let hoveredRoute = $state<string | null>(null);

  // Deduplicate source CIDRs across routes for the left "Trusted Sources" column.
  let sourceNodes = $derived.by(() => {
    const map = new Map<string, { cidr: string; routes: string[] }>();
    for (const r of routes) {
      const cidrs = r.sourceCidrs && r.sourceCidrs.length > 0 ? r.sourceCidrs : ['Local / Configured CIDRs'];
      for (const cidr of cidrs) {
        const entry = map.get(cidr) ?? { cidr, routes: [] };
        entry.routes.push(r.name);
        map.set(cidr, entry);
      }
    }
    if (map.size === 0) {
      return [{ cidr: 'Trusted Network', routes: [] }];
    }
    return Array.from(map.values()).slice(0, 6);
  });

  let enabledCount = $derived(routes.filter((r) => r.enabled).length);

  // Desktop SVG geometry computed reactively from node counts.
  const svgW = 920;
  const rowH = 74;
  const padY = 44;

  let maxRows = $derived(Math.max(sourceNodes.length, routes.length, 2));
  let svgH = $derived(Math.max(300, maxRows * rowH + padY * 2));
  let centerY = $derived(svgH / 2);

  function nodeY(index: number, count: number, totalH: number): number {
    if (count <= 1) return totalH / 2;
    const span = (count - 1) * rowH;
    const start = (totalH - span) / 2;
    return start + index * rowH;
  }

  function bezier(x1: number, y1: number, x2: number, y2: number): string {
    const mx = (x1 + x2) / 2;
    return `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
  }

  function protoBadgeClass(proto: string): string {
    switch (proto) {
      case 'https':
      case 'http':
        return 'chip chip-sky text-[10px] font-semibold uppercase';
      case 'grpc':
        return 'chip chip-indigo text-[10px] font-semibold uppercase';
      case 'udp':
        return 'chip chip-amber text-[10px] font-semibold uppercase';
      default:
        return 'chip chip-neutral text-[10px] font-semibold uppercase';
    }
  }
</script>

<!-- Desktop Interactive Topology Graph -->
<div class="hidden md:block">
  <div class="mb-3 flex items-center justify-between text-xs text-slate-500 dark:text-zinc-400">
    <div class="flex items-center gap-4">
      <span class="inline-flex items-center gap-1.5">
        <span class="h-0.5 w-5 rounded bg-sky-600 dark:bg-sky-400"></span>
        Active route
      </span>
      <span class="inline-flex items-center gap-1.5">
        <span class="h-0.5 w-5 border-t-2 border-dashed border-slate-400 dark:border-zinc-600"></span>
        Disabled route
      </span>
    </div>
    <span>Click any route node to inspect or toggle</span>
  </div>

  <div class="overflow-hidden rounded-xl border border-slate-200 bg-slate-50/70 p-3 dark:border-zinc-800 dark:bg-zinc-950/60">
    <svg
      viewBox="0 0 {svgW} {svgH}"
      class="h-auto w-full select-none"
      role="img"
      aria-label="Alcatraz cell network topology graph"
    >
      <!-- Column zone labels -->
      <text x="115" y="22" text-anchor="middle" class="fill-slate-400 font-mono text-[10px] font-semibold uppercase tracking-widest dark:fill-zinc-500">
        Trusted Sources
      </text>
      <text x="430" y="22" text-anchor="middle" class="fill-sky-700 font-mono text-[10px] font-semibold uppercase tracking-widest dark:fill-sky-400">
        Alcatraz Cell
      </text>
      <text x="760" y="22" text-anchor="middle" class="fill-slate-400 font-mono text-[10px] font-semibold uppercase tracking-widest dark:fill-zinc-500">
        Overlay Upstreams
      </text>

      <!-- Left edges: Sources -> Cell -->
      {#each sourceNodes as src, i (src.cidr)}
        {@const sy = nodeY(i, sourceNodes.length, svgH)}
        {@const active = hoveredRoute ? src.routes.includes(hoveredRoute) : true}
        <path
          d={bezier(210, sy, 330, centerY)}
          fill="none"
          stroke-width={active ? 2 : 1.25}
          class={active
            ? 'stroke-sky-600/70 transition-all dark:stroke-sky-400/70'
            : 'stroke-slate-300/60 transition-all dark:stroke-zinc-700/60'}
        />
      {/each}

      <!-- Right edges: Cell -> Routes -->
      {#each routes as route, i (route.name)}
        {@const ry = nodeY(i, routes.length, svgH)}
        {@const isHighlighted = hoveredRoute === route.name || selectedRoute === route.name}
        <path
          d={bezier(530, centerY, 610, ry)}
          fill="none"
          stroke-width={isHighlighted ? 2.75 : route.enabled ? 2 : 1.5}
          stroke-dasharray={route.enabled ? undefined : '5 5'}
          class={route.enabled
            ? isHighlighted
              ? 'stroke-emerald-500 transition-all dark:stroke-emerald-400'
              : 'stroke-sky-600/80 transition-all dark:stroke-sky-400/80'
            : 'stroke-slate-300 transition-all dark:stroke-zinc-700'}
        />
        <!-- Port label pill on edge -->
        <g transform="translate(570, {(centerY + ry) / 2})">
          <rect
            x="-24"
            y="-9"
            width="48"
            height="18"
            rx="9"
            class="fill-white stroke-slate-200 dark:fill-zinc-900 dark:stroke-zinc-700"
            stroke-width="1"
          />
          <text
            x="0"
            y="0"
            text-anchor="middle"
            dominant-baseline="central"
            class="fill-slate-600 font-mono text-[9.5px] dark:fill-zinc-300"
          >
            :{route.port}
          </text>
        </g>
      {/each}

      <!-- Left Column: Trusted Source Nodes -->
      {#each sourceNodes as src, i (src.cidr)}
        {@const sy = nodeY(i, sourceNodes.length, svgH)}
        <g transform="translate(20, {sy - 24})">
          <rect
            width="190"
            height="48"
            rx="10"
            class="fill-white stroke-slate-200 dark:fill-zinc-900 dark:stroke-zinc-800"
            stroke-width="1.25"
          />
          <circle cx="18" cy="24" r="4" class="fill-sky-600 dark:fill-sky-400" />
          <text x="32" y="21" class="fill-slate-800 font-mono text-[11px] font-semibold dark:fill-zinc-100">
            {src.cidr.length > 20 ? src.cidr.slice(0, 19) + '…' : src.cidr}
          </text>
          <text x="32" y="36" class="fill-slate-500 text-[10px] dark:fill-zinc-400">
            {src.routes.length} {src.routes.length === 1 ? 'route' : 'routes'}
          </text>
        </g>
      {/each}

      <!-- Center Hub: Alcatraz Cell -->
      <g transform="translate(330, {centerY - 62})">
        <rect
          width="200"
          height="124"
          rx="14"
          class="fill-white stroke-sky-600/60 dark:fill-zinc-900 dark:stroke-sky-500/60"
          stroke-width="2"
        />
        <!-- Status dot -->
        <circle
          cx="20"
          cy="22"
          r="5"
          class={status?.up ? 'fill-emerald-500' : 'fill-red-500'}
        />
        <text x="33" y="26" class="fill-slate-900 font-mono text-[12.5px] font-bold dark:fill-zinc-100">
          {status?.cell ?? 'cell'}
        </text>
        <text x="16" y="48" class="fill-slate-500 font-mono text-[10px] dark:fill-zinc-400">
          driver: {status?.driver ?? '-'}
        </text>
        <text x="16" y="65" class="fill-slate-500 font-mono text-[10px] dark:fill-zinc-400">
          role: {status?.role ?? '-'}
        </text>
        <line x1="14" y1="78" x2="186" y2="78" class="stroke-slate-200 dark:stroke-zinc-800" stroke-width="1" />
        <text x="16" y="98" class="fill-slate-700 font-mono text-[10.5px] font-medium dark:fill-zinc-200">
          {status?.peers ?? 0} overlay peers
        </text>
        <text x="16" y="113" class="fill-emerald-600 font-mono text-[10px] dark:fill-emerald-400">
          {enabledCount}/{routes.length} routes active
        </text>
      </g>

      <!-- Right Column: Interactive Route / Upstream Nodes -->
      {#each routes as route, i (route.name)}
        {@const ry = nodeY(i, routes.length, svgH)}
        {@const isSelected = selectedRoute === route.name}
        <g
          transform="translate(610, {ry - 28})"
          class="cursor-pointer"
          role="button"
          tabindex="0"
          aria-label="Inspect route {route.name}"
          onmouseenter={() => (hoveredRoute = route.name)}
          onmouseleave={() => (hoveredRoute = null)}
          onclick={() => onselect(route)}
          onkeydown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              onselect(route);
            }
          }}
        >
          <rect
            width="290"
            height="56"
            rx="10"
            class="{isSelected
              ? 'fill-sky-50 stroke-sky-600 dark:fill-sky-950/50 dark:stroke-sky-400'
              : 'fill-white stroke-slate-200 hover:stroke-sky-500 dark:fill-zinc-900 dark:stroke-zinc-800 dark:hover:stroke-sky-500'} transition-colors"
            stroke-width={isSelected ? 2 : 1.25}
          />
          <!-- Enabled & reachability indicator dot -->
          <circle
            cx="16"
            cy="20"
            r="4.5"
            class={!route.enabled
              ? 'fill-slate-300 dark:fill-zinc-600'
              : route.reachable === false
                ? 'fill-red-500'
                : 'fill-emerald-500'}
          />
          <!-- Route name -->
          <text x="28" y="24" class="fill-slate-900 font-mono text-[11.5px] font-semibold dark:fill-zinc-100">
            {route.name}
          </text>
          <!-- Protocol pill -->
          <rect
            x="222"
            y="10"
            width="56"
            height="18"
            rx="5"
            class="fill-slate-100 dark:fill-zinc-800"
          />
          <text
            x="250"
            y="19"
            text-anchor="middle"
            dominant-baseline="central"
            class="fill-slate-700 font-mono text-[9.5px] font-semibold uppercase dark:fill-zinc-300"
          >
            {route.protocol === 'tls-passthrough' ? 'tls-pt' : route.protocol}
          </text>
          <!-- Upstream target -->
          <text x="16" y="44" class="fill-slate-500 font-mono text-[10px] dark:fill-zinc-400">
            {route.upstream.length > 34 ? route.upstream.slice(0, 33) + '…' : route.upstream}
          </text>
          <!-- Auth mode tag -->
          {#if route.authMode && route.authMode !== 'none'}
            <text
              x="278"
              y="44"
              text-anchor="end"
              class="fill-sky-700 font-mono text-[9.5px] font-medium dark:fill-sky-400"
            >
              {route.authMode}
            </text>
          {/if}
        </g>
      {/each}

      {#if routes.length === 0}
        <g transform="translate(610, {centerY - 24})">
          <rect
            width="290"
            height="48"
            rx="10"
            stroke-dasharray="4 4"
            class="fill-transparent stroke-slate-300 dark:stroke-zinc-700"
          />
          <text x="145" y="28" text-anchor="middle" class="fill-slate-400 text-xs dark:fill-zinc-500">
            No routes configured
          </text>
        </g>
      {/if}
    </svg>
  </div>
</div>

<!-- Mobile Vertical Topology Stack -->
<div class="space-y-3 md:hidden">
  <!-- Trusted Sources Card -->
  <div class="rounded-xl border border-slate-200 bg-white p-3.5 dark:border-zinc-800 dark:bg-zinc-900">
    <div class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">
      Trusted Sources
    </div>
    <div class="mt-2 flex flex-wrap gap-1.5">
      {#each sourceNodes as src (src.cidr)}
        <span class="chip chip-neutral">
          {src.cidr}
        </span>
      {/each}
    </div>
  </div>

  <!-- Connector -->
  <div class="flex justify-center text-slate-400 dark:text-zinc-600" aria-hidden="true">
    <svg class="h-5 w-5" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2">
      <path d="M10 3v12m0 0l-4-4m4 4l4-4" stroke-linecap="round" stroke-linejoin="round" />
    </svg>
  </div>

  <!-- Alcatraz Cell Hub Card -->
  <div class="rounded-xl border-2 border-sky-600/50 bg-white p-4 dark:border-sky-500/50 dark:bg-zinc-900">
    <div class="flex items-center justify-between">
      <div class="flex items-center gap-2">
        <span class="h-2.5 w-2.5 rounded-full {status?.up ? 'bg-emerald-500' : 'bg-red-500'}"></span>
        <span class="font-mono text-sm font-bold">{status?.cell ?? 'cell'}</span>
      </div>
      <span class="chip chip-sky rounded-full">
        {status?.driver ?? '-'}
      </span>
    </div>
    <div class="mt-2 flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-slate-500 dark:text-zinc-400">
      <span>role: {status?.role ?? '-'}</span>
      <span>{status?.peers ?? 0} peers</span>
      <span class="text-emerald-600 dark:text-emerald-400">{enabledCount}/{routes.length} active</span>
    </div>
  </div>

  <!-- Connector -->
  <div class="flex justify-center text-slate-400 dark:text-zinc-600" aria-hidden="true">
    <svg class="h-5 w-5" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2">
      <path d="M10 3v12m0 0l-4-4m4 4l4-4" stroke-linecap="round" stroke-linejoin="round" />
    </svg>
  </div>

  <!-- Route Upstream Cards -->
  <div class="space-y-2">
    <div class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">
      Overlay Upstreams
    </div>
    {#each routes as route (route.name)}
      <div
        role="button"
        tabindex="0"
        onclick={() => onselect(route)}
        onkeydown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            onselect(route);
          }
        }}
        class="flex items-center justify-between gap-3 rounded-xl border bg-white p-3.5 transition-colors dark:bg-zinc-900 {selectedRoute ===
        route.name
          ? 'border-sky-600 dark:border-sky-400'
          : 'border-slate-200 dark:border-zinc-800'}"
      >
        <div class="min-w-0 flex-1">
          <div class="flex items-center gap-2">
            <span class="font-mono text-xs font-semibold truncate">{route.name}</span>
            <span class={protoBadgeClass(route.protocol)}>
              {route.protocol}
            </span>
          </div>
          <div class="mt-1 truncate font-mono text-[11px] text-slate-500 dark:text-zinc-400">
            :{route.port} → {route.upstream}
          </div>
        </div>
        <RouteSwitch
          checked={route.enabled}
          disabled={!(route.canToggle ?? canToggle)}
          label="Toggle route {route.name}"
          ontoggle={() => ontoggle(route.name)}
        />
      </div>
    {:else}
      <div class="rounded-xl border border-dashed border-slate-300 p-6 text-center text-xs text-slate-500 dark:border-zinc-700 dark:text-zinc-400">
        No routes configured.
      </div>
    {/each}
  </div>
</div>
