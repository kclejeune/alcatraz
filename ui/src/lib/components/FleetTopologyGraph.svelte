<script lang="ts">
  import type { FleetCellSummary } from "../api";
  import { bezier, cellKey, groupByCidr, nodeY as layoutY, onActivateKey, truncate } from "../util";

  interface Props {
    cells: FleetCellSummary[];
    selectedCell: string | null;
    onselect: (cell: FleetCellSummary) => void;
  }

  let { cells, selectedCell, onselect }: Props = $props();

  let hoveredCell = $state<string | null>(null);

  const networkId = (c: FleetCellSummary) => c.overlayNetwork || c.driver || "overlay";

  // Left column: deduplicated trusted source CIDRs across all cells.
  let sourceNodes = $derived.by(() => {
    const groups = groupByCidr(
      cells.map((c) => ({ name: cellKey(c), sourceCidrs: c.sourceCidrs })),
      "Configured CIDRs",
    );
    return groups.length > 0 ? groups.slice(0, 8) : [{ cidr: "Trusted Networks", members: [] }];
  });

  // Right column: overlay networks grouped by overlayNetwork (or driver).
  let networkNodes = $derived.by(() => {
    const map = new Map<
      string,
      { id: string; cells: string[]; routesActive: number; routesTotal: number }
    >();
    for (const c of cells) {
      const id = networkId(c);
      let entry = map.get(id);
      if (!entry) map.set(id, (entry = { id, cells: [], routesActive: 0, routesTotal: 0 }));
      entry.cells.push(c.name);
      entry.routesActive += c.routesConfigured ?? c.routesActive;
      entry.routesTotal += c.routesTotal;
    }
    return Array.from(map.values());
  });

  const svgW = 940;
  const rowH = 74;
  const padY = 44;

  let maxRows = $derived(Math.max(sourceNodes.length, cells.length, networkNodes.length, 2));
  let svgH = $derived(Math.max(300, maxRows * rowH + padY * 2));

  const nodeY = (index: number, count: number) => layoutY(index, count, svgH, rowH);

  // Edge endpoints resolved once per data/layout change instead of per render pass.
  let sourceEdges = $derived.by(() => {
    const cellIndex = new Map(cells.map((c, i) => [cellKey(c), i]));
    return sourceNodes.flatMap((src, si) =>
      src.members.map((id) => ({
        key: `${src.cidr}|${id}`,
        cell: id,
        d: bezier(
          210,
          nodeY(si, sourceNodes.length),
          330,
          nodeY(cellIndex.get(id) ?? 0, cells.length),
        ),
      })),
    );
  });

  let networkEdges = $derived.by(() => {
    const netIndex = new Map(networkNodes.map((n, i) => [n.id, i]));
    return cells.map((cell, ci) => ({
      cell,
      d: bezier(
        580,
        nodeY(ci, cells.length),
        690,
        nodeY(netIndex.get(networkId(cell)) ?? 0, networkNodes.length),
      ),
    }));
  });
</script>

<!-- Desktop Interactive Fleet Topology -->
<div class="hidden md:block">
  <div class="mb-3 flex items-center justify-between text-xs text-slate-500 dark:text-zinc-400">
    <div class="flex items-center gap-4">
      <span class="inline-flex items-center gap-1.5">
        <span class="h-2 w-2 rounded-full bg-emerald-500"></span>
        Cell online
      </span>
      <span class="inline-flex items-center gap-1.5">
        <span class="h-2 w-2 rounded-full bg-red-500"></span>
        Cell degraded / offline
      </span>
    </div>
    <span>Click any cell to inspect routes or jump to its Admin UI</span>
  </div>

  <div
    class="overflow-hidden rounded-xl border border-slate-200 bg-slate-50/70 p-3 dark:border-zinc-800 dark:bg-zinc-950/60"
  >
    <svg
      viewBox="0 0 {svgW} {svgH}"
      class="h-auto w-full select-none"
      role="img"
      aria-label="Alcatraz multi-cell fleet topology graph"
    >
      <!-- Column zone labels -->
      <text
        x="115"
        y="22"
        text-anchor="middle"
        class="fill-slate-400 font-mono text-[10px] font-semibold uppercase tracking-widest dark:fill-zinc-500"
      >
        Trusted Sources
      </text>
      <text
        x="455"
        y="22"
        text-anchor="middle"
        class="fill-sky-700 font-mono text-[10px] font-semibold uppercase tracking-widest dark:fill-sky-400"
      >
        Isolated Cells ({cells.length})
      </text>
      <text
        x="805"
        y="22"
        text-anchor="middle"
        class="fill-slate-400 font-mono text-[10px] font-semibold uppercase tracking-widest dark:fill-zinc-500"
      >
        Overlay Networks ({networkNodes.length})
      </text>

      <!-- Left edges: Source CIDRs -> Cells -->
      {#each sourceEdges as edge (edge.key)}
        {@const active = hoveredCell ? hoveredCell === edge.cell : true}
        <path
          d={edge.d}
          fill="none"
          stroke-width={active ? 1.85 : 1}
          class={
            active
              ? "stroke-sky-600/65 transition-all dark:stroke-sky-400/65"
              : "stroke-slate-300/50 transition-all dark:stroke-zinc-700/50"
          }
        />
      {/each}

      <!-- Right edges: Cells -> Overlay Networks -->
      {#each networkEdges as { cell, d } (cellKey(cell))}
        {@const cid = cellKey(cell)}
        {@const isHighlighted = hoveredCell === cid || selectedCell === cid}
        <path
          {d}
          fill="none"
          stroke-width={isHighlighted ? 2.5 : cell.up ? 1.85 : 1.25}
          stroke-dasharray={cell.up ? undefined : "5 5"}
          class={
            cell.up
              ? isHighlighted
                ? "stroke-emerald-500 transition-all dark:stroke-emerald-400"
                : "stroke-sky-600/75 transition-all dark:stroke-sky-400/75"
              : "stroke-red-400/70 transition-all dark:stroke-red-500/60"
          }
        />
      {/each}

      <!-- Left Column: Source CIDR Nodes -->
      {#each sourceNodes as src, i (src.cidr)}
        {@const sy = nodeY(i, sourceNodes.length)}
        <g transform="translate(20, {sy - 24})">
          <rect
            width="190"
            height="48"
            rx="10"
            class="fill-white stroke-slate-200 dark:fill-zinc-900 dark:stroke-zinc-800"
            stroke-width="1.25"
          />
          <circle cx="18" cy="24" r="4" class="fill-sky-600 dark:fill-sky-400" />
          <text
            x="32"
            y="21"
            class="fill-slate-800 font-mono text-[11px] font-semibold dark:fill-zinc-100"
          >
            {truncate(src.cidr, 20)}
          </text>
          <text x="32" y="36" class="fill-slate-500 text-[10px] dark:fill-zinc-400">
            {src.members.length} {src.members.length === 1 ? "cell" : "cells"}
          </text>
        </g>
      {/each}

      <!-- Center Column: Interactive Cell Nodes -->
      {#each cells as cell, i (cellKey(cell))}
        {@const cid = cellKey(cell)}
        {@const cy = nodeY(i, cells.length)}
        {@const isSelected = selectedCell === cid}
        <g
          transform="translate(330, {cy - 28})"
          class="cursor-pointer outline-none focus-visible:outline-2 focus-visible:outline-sky-500"
          role="button"
          tabindex="0"
          aria-label="Inspect cell {cell.name}"
          onmouseenter={() => (hoveredCell = cid)}
          onmouseleave={() => (hoveredCell = null)}
          onclick={() => onselect(cell)}
          onkeydown={onActivateKey(() => onselect(cell))}
        >
          <rect
            width="250"
            height="56"
            rx="10"
            class="{isSelected
              ? 'fill-sky-50 stroke-sky-600 dark:fill-sky-950/50 dark:stroke-sky-400'
              : 'fill-white stroke-slate-200 hover:stroke-sky-500 dark:fill-zinc-900 dark:stroke-zinc-800 dark:hover:stroke-sky-500'} transition-colors"
            stroke-width={isSelected ? 2 : 1.25}
          />
          <circle
            cx="16"
            cy="20"
            r="4.5"
            class={
              !cell.up
                ? "fill-red-500"
                : cell.unreachableRoutes > 0
                  ? "fill-amber-500"
                  : "fill-emerald-500"
            }
          />
          <text
            x="28"
            y="24"
            class="fill-slate-900 font-mono text-[11.5px] font-semibold dark:fill-zinc-100"
          >
            {truncate(cell.name, 18)}
          </text>
          <rect
            x="176"
            y="11"
            width="64"
            height="18"
            rx="5"
            class="fill-slate-100 dark:fill-zinc-800"
          />
          <text
            x="208"
            y="20"
            text-anchor="middle"
            dominant-baseline="central"
            class="fill-slate-700 font-mono text-[9.5px] font-semibold dark:fill-zinc-300"
          >
            {truncate(cell.driver || "unknown", 9)}
          </text>
          <text x="28" y="44" class="fill-slate-500 font-mono text-[10px] dark:fill-zinc-400">
            {cell.routesConfigured ?? cell.routesActive}/{cell.routesTotal} routes ·
            {cell.configOnly ? "configured" : cell.peers + " peers"}
          </text>
        </g>
      {/each}

      <!-- Right Column: Overlay Network Nodes -->
      {#each networkNodes as net, i (net.id)}
        {@const ny = nodeY(i, networkNodes.length)}
        <g transform="translate(690, {ny - 26})">
          <rect
            width="230"
            height="52"
            rx="10"
            class="fill-white stroke-slate-200 dark:fill-zinc-900 dark:stroke-zinc-800"
            stroke-width="1.25"
          />
          <circle cx="16" cy="20" r="4" class="fill-indigo-500 dark:fill-indigo-400" />
          <text
            x="28"
            y="24"
            class="fill-slate-900 font-mono text-[11.5px] font-semibold dark:fill-zinc-100"
          >
            {truncate(net.id, 22)}
          </text>
          <text x="28" y="40" class="fill-slate-500 font-mono text-[10px] dark:fill-zinc-400">
            {net.cells.length} {net.cells.length === 1 ? "cell" : "cells"} · {net.routesActive}/{
              net.routesTotal
            }
            routes
          </text>
        </g>
      {/each}

      {#if cells.length === 0}
        <g transform="translate(330, {svgH / 2 - 24})">
          <rect
            width="250"
            height="48"
            rx="10"
            stroke-dasharray="4 4"
            class="fill-transparent stroke-slate-300 dark:stroke-zinc-700"
          />
          <text
            x="125"
            y="28"
            text-anchor="middle"
            class="fill-slate-400 text-xs dark:fill-zinc-500"
          >
            No cells discovered yet
          </text>
        </g>
      {/if}
    </svg>
  </div>
</div>

<!-- Mobile Vertical Fleet Stack -->
<div class="space-y-3 md:hidden">
  {#each cells as cell (cellKey(cell))}
    <button
      type="button"
      onclick={() => onselect(cell)}
      class="flex w-full items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white p-3.5 text-left transition-colors hover:border-sky-500 dark:border-zinc-800 dark:bg-zinc-900"
    >
      <div class="min-w-0 flex-1">
        <div class="flex items-center gap-2">
          <span
            class="h-2 w-2 shrink-0 rounded-full {cell.up ? 'bg-emerald-500' : 'bg-red-500'}"
          ></span>
          <span class="truncate font-mono text-xs font-semibold">{cell.name}</span>
          <span class="chip chip-neutral">{cell.driver}</span>
        </div>
        <div class="mt-1 font-mono text-[11px] text-slate-500 dark:text-zinc-400">
          {cell.overlayNetwork || cell.driver} · {cell.routesConfigured ?? cell.routesActive}/{
            cell.routesTotal
          }
          routes · {cell.configOnly ? "configured" : cell.peers + " peers"}
        </div>
      </div>
      <svg
        class="h-4 w-4 shrink-0 text-slate-400"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="2"
      >
        <path d="M9 18l6-6-6-6" stroke-linecap="round" stroke-linejoin="round" />
      </svg>
    </button>
  {:else}
    <div
      class="rounded-xl border border-dashed border-slate-300 p-6 text-center text-xs text-slate-500 dark:border-zinc-700 dark:text-zinc-400"
    >
      No cells discovered yet.
    </div>
  {/each}
</div>
