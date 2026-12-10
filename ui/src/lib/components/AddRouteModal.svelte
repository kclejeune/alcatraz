<script lang="ts">
  import type { NewRouteInput } from '$lib/api';

  interface Props {
    open: boolean;
    onclose: () => void;
    onsubmit: (input: NewRouteInput) => Promise<void>;
  }

  let { open, onclose, onsubmit }: Props = $props();

  let name = $state('');
  let protocol = $state('tcp');
  let port = $state(8080);
  let upstreamHost = $state('');
  let upstreamPort = $state(80);
  let sourceCidr = $state('127.0.0.1/32');
  let hostHeader = $state('');
  let pathPrefixes = $state('');
  let stripPathPrefix = $state(false);
  let rateRps = $state('');
  let rateBurst = $state('10');
  let submitting = $state(false);
  let submitError = $state<string | null>(null);

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape' && open) {
      onclose();
    }
  }

  async function handleSubmit(e: SubmitEvent) {
    e.preventDefault();
    submitting = true;
    submitError = null;
    try {
      const cidrs = sourceCidr
        .split(',')
        .map((c) => c.trim())
        .filter(Boolean);
      const isHTTP = protocol === 'http' || protocol === 'https';
      const hosts = isHTTP
        ? hostHeader
            .split(',')
            .map((h) => h.trim())
            .filter(Boolean)
        : [];
      const paths = isHTTP
        ? pathPrefixes
            .split(',')
            .map((p) => p.trim())
            .filter(Boolean)
        : [];
      const rps = isHTTP ? Number(rateRps) : 0;
      const burst = Number(rateBurst) || 10;
      await onsubmit({
        name: name.trim(),
        listen: {
          port: Number(port),
          protocol,
          ...(hosts.length > 0 ? { hosts } : {}),
          ...(paths.length > 0 ? { paths, stripPathPrefix } : {}),
        },
        upstream: {
          host: upstreamHost.trim(),
          port: Number(upstreamPort),
        },
        ...(cidrs.length > 0 ? { sources: { cidrs } } : {}),
        ...(rps > 0 ? { limits: { rateLimit: { requestsPerSecond: rps, burst } } } : {}),
        auth: { inbound: { mode: 'none' } },
      });
      name = '';
      upstreamHost = '';
      hostHeader = '';
      pathPrefixes = '';
      stripPathPrefix = false;
      rateRps = '';
      onclose();
    } catch (err) {
      submitError = err instanceof Error ? err.message : String(err);
    } finally {
      submitting = false;
    }
  }
</script>

<svelte:window onkeydown={handleKeydown} />

{#if open}
  <div class="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-label="Add dynamic route">
    <button
      type="button"
      aria-label="Close modal"
      onclick={onclose}
      class="fixed inset-0 bg-slate-950/50 backdrop-blur-[1px] dark:bg-black/70"
    ></button>

    <div class="relative z-10 max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-zinc-800 dark:bg-zinc-900">
      <div class="flex items-center justify-between border-b border-slate-200 px-5 py-4 dark:border-zinc-800">
        <h3 class="text-sm font-semibold">Add Dynamic Route</h3>
        <button
          type="button"
          onclick={onclose}
          aria-label="Close"
          class="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-zinc-800 dark:hover:text-zinc-200"
        >
          <svg class="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M18 6L6 18M6 6l12 12" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
        </button>
      </div>

      <form onsubmit={handleSubmit} class="space-y-4 p-5">
        {#if submitError}
          <div class="rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900 dark:bg-red-950/60 dark:text-red-300">
            {submitError}
          </div>
        {/if}
        <div class="grid gap-3 sm:grid-cols-2">
          <label class="block">
            <span class="font-mono text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-zinc-400">
              Route Name
            </span>
            <input
              bind:value={name}
              required
              placeholder="grafana-temp"
              class="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs focus:border-sky-600 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950"
            />
          </label>
          <label class="block">
            <span class="font-mono text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-zinc-400">
              Protocol
            </span>
            <select
              bind:value={protocol}
              class="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs focus:border-sky-600 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950"
            >
              <option value="tcp">tcp</option>
              <option value="udp">udp</option>
              <option value="http">http</option>
            </select>
          </label>
        </div>

        <div class="grid gap-3 sm:grid-cols-3">
          <label class="block">
            <span class="font-mono text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-zinc-400">
              Listen Port
            </span>
            <input
              type="number"
              bind:value={port}
              min="1"
              max="65535"
              required
              class="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs focus:border-sky-600 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950"
            />
          </label>
          <label class="block sm:col-span-2">
            <span class="font-mono text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-zinc-400">
              Overlay Upstream
            </span>
            <div class="mt-1 flex gap-2">
              <input
                bind:value={upstreamHost}
                required
                placeholder="service.tail1234.ts.net"
                class="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs focus:border-sky-600 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950"
              />
              <input
                type="number"
                bind:value={upstreamPort}
                min="1"
                max="65535"
                required
                class="w-24 rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs focus:border-sky-600 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950"
              />
            </div>
          </label>
        </div>

        <div class="grid gap-3 sm:grid-cols-2">
          <label class="block">
            <span class="font-mono text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-zinc-400">
              Allowed Source CIDRs
            </span>
            <input
              bind:value={sourceCidr}
              required
              placeholder="192.168.10.0/24"
              class="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs focus:border-sky-600 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950"
            />
          </label>
          {#if protocol === 'http'}
            <label class="block">
              <span class="font-mono text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-zinc-400">
                Virtual Host (optional)
              </span>
              <input
                bind:value={hostHeader}
                placeholder="app.example.com"
                class="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs focus:border-sky-600 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950"
              />
            </label>
          {/if}
        </div>

        {#if protocol === 'http'}
          <div class="grid gap-3 sm:grid-cols-2">
            <label class="block">
              <span class="font-mono text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-zinc-400">
                Path Prefixes (optional)
              </span>
              <input
                bind:value={pathPrefixes}
                placeholder="/api, /v2"
                class="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs focus:border-sky-600 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950"
              />
            </label>
            <label class="block">
              <span class="font-mono text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-zinc-400">
                Rate Limit (req/s, optional)
              </span>
              <div class="mt-1 flex gap-2">
                <input
                  type="number"
                  step="any"
                  min="0"
                  bind:value={rateRps}
                  placeholder="20"
                  class="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs focus:border-sky-600 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950"
                />
                <input
                  type="number"
                  min="1"
                  bind:value={rateBurst}
                  placeholder="burst"
                  title="Burst size"
                  class="w-20 rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs focus:border-sky-600 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950"
                />
              </div>
            </label>
          </div>
          {#if pathPrefixes.trim()}
            <label class="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-zinc-300">
              <input type="checkbox" bind:checked={stripPathPrefix} class="rounded border-slate-300 dark:border-zinc-700" />
              Strip matched path prefix before forwarding upstream
            </label>
          {/if}
        {/if}

        <div class="flex items-center justify-end gap-2 pt-2">
          <button
            type="button"
            onclick={onclose}
            class="rounded-lg border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-zinc-700 dark:text-zinc-300 dark:hover:bg-zinc-800"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            class="rounded-lg bg-sky-700 px-4 py-2 text-xs font-medium text-white hover:bg-sky-800 disabled:opacity-50 dark:bg-sky-600 dark:hover:bg-sky-500"
          >
            {submitting ? 'Saving...' : 'Save Route'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}
