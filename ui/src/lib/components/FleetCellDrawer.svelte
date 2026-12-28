<script lang="ts">
  import type { FleetCellSummary } from "../api";
  import { HEALTH_STYLE, routeHealth, safeExternalURL } from "../util";
  import Drawer from "./Drawer.svelte";

  interface Props {
    cell: FleetCellSummary | null;
    onclose: () => void;
  }

  let { cell, onclose }: Props = $props();
</script>

{#snippet metric(label: string, value: string | number, valueClass = "")}
  <div class="px-3.5 py-2.5">
    <div class="font-mono text-[10px] uppercase tracking-wider text-slate-400 dark:text-zinc-500">
      {label}
    </div>
    <div class="mt-1 font-mono text-sm font-semibold tabular-nums {valueClass}">{value}</div>
  </div>
{/snippet}

{#if cell}
  <Drawer
    label="Cell {cell.name} details"
    backdropLabel="Close cell inspector"
    bodyClass="space-y-5"
    {onclose}
  >
    {#snippet header()}
      <div class="flex items-center gap-2">
        <span
          class="h-2.5 w-2.5 shrink-0 rounded-full {cell.up ? 'bg-emerald-500' : 'bg-red-500'}"
        ></span>
        <h3 class="truncate font-mono text-base font-semibold">{cell.name}</h3>
        <span class="chip chip-neutral">{cell.driver}</span>
        {#if cell.phase}<span class="chip chip-neutral">{cell.phase}</span>{/if}
      </div>
      <p class="mt-0.5 font-mono text-xs text-slate-500 dark:text-zinc-400">
        {cell.overlayNetwork || cell.driver} · {cell.role || "dialer"}{cell.namespace
          ? ` · ns/${cell.namespace}`
          : ""}
      </p>
    {/snippet}

    {#if cell.error}
      <div
        class="rounded-xl border border-red-200 bg-red-50/70 px-3.5 py-2.5 font-mono text-xs text-red-700 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-300"
      >
        {cell.error}
      </div>
    {/if}

    <!-- 2x2 Summary Metrics -->
    <div
      class="grid grid-cols-2 divide-x divide-y divide-slate-200 overflow-hidden rounded-xl border border-slate-200 bg-slate-50/70 dark:divide-zinc-800 dark:border-zinc-800 dark:bg-zinc-950/60"
    >
      {@render metric(
        cell.configOnly ? "Configured routes" : "Active routes",
        `${cell.routesConfigured ?? cell.routesActive} / ${cell.routesTotal}`,
      )}
      {@render metric("Overlay Peers", cell.configOnly ? "–" : cell.peers)}
      {@render metric("Requests", cell.configOnly ? "–" : cell.totalConns)}
      {@render metric(
        "Errors",
        cell.configOnly ? "–" : cell.totalErrors,
        cell.configOnly ? "" : cell.totalErrors > 0 ? "text-red-600 dark:text-red-400" : "",
      )}
    </div>

    <!-- Source CIDRs -->
    {#if cell.sourceCidrs?.length}
      <section>
        <h4 class="section-label">Allowed Source CIDRs</h4>
        <div class="mt-2 flex flex-wrap gap-1.5">
          {#each cell.sourceCidrs as cidr (cidr)}
            <span class="chip chip-neutral">{cidr}</span>
          {/each}
        </div>
      </section>
    {/if}

    <!-- Cell Routes -->
    <section>
      <h4 class="section-label">Routes ({cell.routes?.length ?? 0})</h4>
      <div
        class="mt-2 divide-y divide-slate-200 overflow-hidden rounded-xl border border-slate-200 dark:divide-zinc-800 dark:border-zinc-800"
      >
        {#each cell.routes ?? [] as rt (rt.name)}
          <div class="px-3.5 py-2.5 text-xs">
            <div class="flex items-center justify-between gap-2">
              <span class="inline-flex min-w-0 items-center gap-1.5 font-mono font-semibold">
                <span
                  title={HEALTH_STYLE[routeHealth(rt)].label}
                  class="h-2 w-2 shrink-0 rounded-full {HEALTH_STYLE[routeHealth(rt)].bg}"
                ></span>
                <span class="truncate">{rt.name}</span>
              </span>
              <div class="flex shrink-0 items-center gap-1">
                {#if rt.crowdsec}
                  <span class="chip chip-sky">crowdsec</span>
                {/if}
                <span class="chip chip-neutral">{rt.protocol}:{rt.port}</span>
              </div>
            </div>
            <div
              class="mt-1 flex items-center justify-between gap-2 font-mono text-[11px] text-slate-500 dark:text-zinc-400"
            >
              <span class="truncate">{rt.upstream}</span>
              <span class="shrink-0">{rt.authMode || "none"}</span>
            </div>
          </div>
        {:else}
          <div class="px-3.5 py-4 text-center text-xs text-slate-500 dark:text-zinc-400">
            No routes reported.
          </div>
        {/each}
      </div>
    </section>

    {#snippet footer()}
      {@const safeUrl = safeExternalURL(cell.uiUrl)}
      {#if safeUrl}
        <div class="border-t border-slate-200 px-5 py-3.5 dark:border-zinc-800">
          <a
            href={safeUrl}
            target="_blank"
            rel="noopener noreferrer"
            class="btn btn-primary w-full justify-center"
          >
            Open Cell Admin UI ↗
          </a>
        </div>
      {/if}
    {/snippet}
  </Drawer>
{/if}
