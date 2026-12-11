<script lang="ts">
  import type { FleetCellSummary } from '$lib/api';

  interface Props {
    cell: FleetCellSummary | null;
    onclose: () => void;
  }

  let { cell, onclose }: Props = $props();

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape' && cell) {
      onclose();
    }
  }
</script>

<svelte:window onkeydown={handleKeydown} />

{#if cell}
  <div class="fixed inset-0 z-40 flex justify-end" role="dialog" aria-modal="true" aria-label="Cell {cell.name} details">
    <button
      type="button"
      aria-label="Close cell inspector"
      onclick={onclose}
      class="fixed inset-0 bg-slate-950/40 backdrop-blur-[1px] dark:bg-black/60"
    ></button>

    <aside class="relative z-10 flex h-full w-full max-w-md flex-col border-l border-slate-200 bg-white shadow-2xl dark:border-zinc-800 dark:bg-zinc-900">
      <div class="flex items-center justify-between border-b border-slate-200 px-5 py-4 dark:border-zinc-800">
        <div class="min-w-0">
          <div class="flex items-center gap-2">
            <span class="h-2.5 w-2.5 shrink-0 rounded-full {cell.up ? 'bg-emerald-500' : 'bg-red-500'}"></span>
            <h3 class="truncate font-mono text-base font-semibold">{cell.name}</h3>
            <span class="chip chip-neutral">{cell.driver}</span>
          </div>
          <p class="mt-0.5 font-mono text-xs text-slate-500 dark:text-zinc-400">
            {cell.overlayNetwork || cell.driver} · {cell.role || 'dialer'}{cell.namespace ? ` · ns/${cell.namespace}` : ''}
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
        {#if cell.error}
          <div class="rounded-xl border border-red-200 bg-red-50/70 px-3.5 py-2.5 font-mono text-xs text-red-700 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-300">
            Poll error: {cell.error}
          </div>
        {/if}

        <!-- 2x2 Summary Metrics -->
        <div class="grid grid-cols-2 divide-x divide-y divide-slate-200 overflow-hidden rounded-xl border border-slate-200 bg-slate-50/70 dark:divide-zinc-800 dark:border-zinc-800 dark:bg-zinc-950/60">
          <div class="px-3.5 py-2.5">
            <div class="font-mono text-[10px] uppercase tracking-wider text-slate-400 dark:text-zinc-500">Active Routes</div>
            <div class="mt-1 font-mono text-sm font-semibold tabular-nums">{cell.routesActive} / {cell.routesTotal}</div>
          </div>
          <div class="px-3.5 py-2.5">
            <div class="font-mono text-[10px] uppercase tracking-wider text-slate-400 dark:text-zinc-500">Overlay Peers</div>
            <div class="mt-1 font-mono text-sm font-semibold tabular-nums">{cell.peers}</div>
          </div>
          <div class="px-3.5 py-2.5">
            <div class="font-mono text-[10px] uppercase tracking-wider text-slate-400 dark:text-zinc-500">Requests</div>
            <div class="mt-1 font-mono text-sm font-semibold tabular-nums">{cell.totalConns}</div>
          </div>
          <div class="px-3.5 py-2.5">
            <div class="font-mono text-[10px] uppercase tracking-wider text-slate-400 dark:text-zinc-500">Errors</div>
            <div class="mt-1 font-mono text-sm font-semibold tabular-nums {cell.totalErrors > 0 ? 'text-red-600 dark:text-red-400' : ''}">
              {cell.totalErrors}
            </div>
          </div>
        </div>

        <!-- Source CIDRs -->
        {#if cell.sourceCidrs && cell.sourceCidrs.length > 0}
          <div>
            <div class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">
              Allowed Source CIDRs
            </div>
            <div class="mt-2 flex flex-wrap gap-1.5">
              {#each cell.sourceCidrs as cidr (cidr)}
                <span class="chip chip-neutral">{cidr}</span>
              {/each}
            </div>
          </div>
        {/if}

        <!-- Cell Routes -->
        <div>
          <div class="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-zinc-500">
            Routes ({cell.routes?.length ?? 0})
          </div>
          <div class="mt-2 divide-y divide-slate-200 overflow-hidden rounded-xl border border-slate-200 dark:divide-zinc-800 dark:border-zinc-800">
            {#each cell.routes ?? [] as rt (rt.name)}
              <div class="px-3.5 py-2.5 text-xs">
                <div class="flex items-center justify-between gap-2">
                  <span class="inline-flex min-w-0 items-center gap-1.5 font-mono font-semibold">
                    <span
                      class="h-2 w-2 shrink-0 rounded-full {!rt.enabled
                        ? 'bg-slate-300 dark:bg-zinc-600'
                        : rt.reachable === false
                          ? 'bg-red-500'
                          : 'bg-emerald-500'}"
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
                <div class="mt-1 flex items-center justify-between gap-2 font-mono text-[11px] text-slate-500 dark:text-zinc-400">
                  <span class="truncate">{rt.upstream}</span>
                  <span class="shrink-0">{rt.authMode || 'none'}</span>
                </div>
              </div>
            {:else}
              <div class="px-3.5 py-4 text-center text-xs text-slate-500 dark:text-zinc-400">
                No routes reported.
              </div>
            {/each}
          </div>
        </div>
      </div>

      {#if cell.uiUrl}
        <div class="border-t border-slate-200 px-5 py-3.5 dark:border-zinc-800">
          <a
            href={cell.uiUrl}
            target="_blank"
            rel="noopener noreferrer"
            class="btn btn-primary w-full justify-center"
          >
            Open Cell Admin UI ↗
          </a>
        </div>
      {/if}
    </aside>
  </div>
{/if}
