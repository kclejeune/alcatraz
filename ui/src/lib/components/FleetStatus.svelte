<script lang="ts">
  import type { FleetSnapshot } from '$lib/api';
  let { fleet }: { fleet: FleetSnapshot | null } = $props();
  import { fleetRouteCounts } from '$lib/util';
  let counts = $derived(fleetRouteCounts(fleet?.cells ?? []));
  let spec = $derived(counts.configOnly);
</script>
{#if fleet?.partial}<p role="alert">Some namespaces could not be read. Totals are incomplete.</p>{/if}
{#if counts.mixed}
  <p class="text-xs">Activity totals cover reporting cells. Configuration-only cells have {counts.configured} of {counts.configuredTotal} routes enabled.</p>
{/if}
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
          <span class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">{spec ? 'Configured routes' : 'Active routes'}</span>
          <span class="font-mono text-xs font-semibold tabular-nums">
            {spec ? counts.configured : counts.active} / {spec ? counts.configuredTotal : counts.liveTotal}
          </span>
        </div>
        <div class="flex h-11 items-center justify-between border-r border-slate-200 px-4 dark:border-zinc-800">
          <span class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">Overlay Peers</span>
          <span class="font-mono text-xs font-semibold tabular-nums">{spec ? 'Unknown' : fleet?.totals.peers ?? 0}</span>
        </div>
        <div class="flex h-11 items-center justify-between px-4">
          <span class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">Requests</span>
          <span class="font-mono text-xs font-semibold tabular-nums">
            {spec ? 'Unknown' : fleet?.totals.totalConns ?? 0}
            {#if (fleet?.totals.totalErrors ?? 0) > 0}
              <span class="ml-1 text-red-600 dark:text-red-400">({fleet?.totals.totalErrors} err)</span>
            {/if}
          </span>
        </div>
      </section>
