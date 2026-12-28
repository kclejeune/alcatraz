<script lang="ts">
  import type { NewRouteInput, PeerInfo, RouteSummary, TrustedHeaderProfile } from "../api";
  import {
    buildNewRouteAuth,
    errorMessage,
    isL7Protocol,
    newRouteAuthForm,
    splitList,
  } from "../util";

  interface Props {
    open: boolean;
    editRoute?: RouteSummary | null;
    peers?: PeerInfo[];
    oidcClients?: string[];
    trustedHeader?: TrustedHeaderProfile;
    onclose: () => void;
    onsubmit: (input: NewRouteInput, isEdit: boolean) => Promise<void>;
  }

  let {
    open,
    editRoute = null,
    peers = [],
    oidcClients = [],
    trustedHeader,
    onclose,
    onsubmit,
  }: Props = $props();

  let name = $state("");
  let protocol = $state("tcp");
  let port = $state(8080);
  let upstreamHost = $state("");
  let upstreamPort = $state(80);
  let sourceCidr = $state("127.0.0.1/32");
  let hostHeader = $state("");
  let pathPrefixes = $state("");
  let stripPathPrefix = $state(false);
  let sniHosts = $state("");
  let rateRps = $state("");
  let rateBurst = $state("10");
  let authForm = $state(newRouteAuthForm());
  let submitting = $state(false);
  let submitError = $state<string | null>(null);

  let isEdit = $derived(Boolean(editRoute));
  let isL7Form = $derived(protocol === "http" || protocol === "grpc");

  function splitHostPort(addr: string): { host: string; port: number } {
    if (addr.startsWith("[")) {
      const idx = addr.lastIndexOf("]:");
      if (idx > 0) {
        return { host: addr.slice(1, idx), port: Number(addr.slice(idx + 2)) || 80 };
      }
    }
    const idx = addr.lastIndexOf(":");
    if (idx > 0) {
      return { host: addr.slice(0, idx), port: Number(addr.slice(idx + 1)) || 80 };
    }
    return { host: addr, port: 80 };
  }

  // Reset the form from the route being edited (or defaults) each time the modal opens.
  $effect(() => {
    if (!open) return;
    submitError = null;
    const r = editRoute;
    const up = r ? splitHostPort(r.upstream) : { host: "", port: 80 };
    const rate = r?.ratePolicy;
    name = r?.name ?? "";
    protocol = r?.protocol ?? "tcp";
    port = r?.port ?? 8080;
    upstreamHost = up.host;
    upstreamPort = up.port;
    sourceCidr = r?.inheritedCidrs ? "" : r?.sourceCidrs?.join(", ") || "127.0.0.1/32";
    hostHeader = r?.hosts?.join(", ") ?? "";
    pathPrefixes = r?.paths?.join(", ") ?? "";
    stripPathPrefix = Boolean(r?.stripPathPrefix);
    sniHosts = r?.sni?.join(", ") ?? "";
    rateRps = rate ? String(rate.requestsPerSecond) : "";
    rateBurst = String(rate?.burst ?? 10);
    authForm = newRouteAuthForm();
  });

  // Reset L7-only auth selection if user switches from an L7 protocol to an L4 protocol.
  $effect(() => {
    if (
      (!isL7Form && authForm.authMode === "trustedHeader") ||
      (protocol !== "http" && authForm.authMode === "oidc")
    ) {
      authForm.authMode = "";
      authForm.confirmUnauthenticated = false;
    }
  });

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === "Escape" && open) {
      onclose();
    }
  }

  function selectPeer(e: Event) {
    const val = (e.target as HTMLSelectElement).value;
    if (val) {
      upstreamHost = val;
    }
  }

  async function handleSubmit(e: SubmitEvent) {
    e.preventDefault();
    submitting = true;
    submitError = null;
    try {
      const cidrs = splitList(sourceCidr);
      const isL7 = isL7Protocol(protocol);
      const isHTTP = protocol === "http" || protocol === "https";
      const hosts = isL7 ? splitList(hostHeader) : [];
      const paths = isHTTP ? splitList(pathPrefixes) : [];
      const sni = protocol === "tls-passthrough" ? splitList(sniHosts) : [];
      const rps = isL7 ? Number(rateRps) : 0;
      const burst = Number(rateBurst) || 10;
      const auth = isEdit ? undefined : buildNewRouteAuth({ protocol, trustedHeader, ...authForm });
      await onsubmit(
        {
          name: name.trim(),
          listen: {
            port: Number(port),
            protocol,
            ...(hosts.length > 0 ? { hosts } : {}),
            ...(paths.length > 0 ? { paths, stripPathPrefix } : {}),
            ...(sni.length > 0 ? { sni } : {}),
          },
          upstream: {
            host: upstreamHost.trim(),
            port: Number(upstreamPort),
          },
          ...(isEdit || cidrs.length > 0 ? { sources: { cidrs } } : {}),
          ...(rps > 0
            ? { limits: { rateLimit: { requestsPerSecond: rps, burst } } }
            : isEdit
              ? { limits: {} }
              : {}),
          ...(auth ? { auth } : {}),
        },
        isEdit,
      );
      onclose();
    } catch (err) {
      submitError = errorMessage(err);
    } finally {
      submitting = false;
    }
  }
</script>

<svelte:window onkeydown={handleKeydown} />

{#snippet fieldLabel(text: string, hint?: string)}
  <span
    class="mb-1.5 flex h-4 items-center justify-between gap-2 text-xs font-medium text-slate-700 dark:text-zinc-300"
  >
    {text}
    {#if hint}
      <span class="truncate text-[11px] font-normal text-slate-400 dark:text-zinc-500">{hint}</span>
    {/if}
  </span>
{/snippet}

{#snippet sectionHeader(title: string, description: string)}
  <div class="mb-3.5">
    <h4 class="text-[13px] font-semibold text-slate-900 dark:text-zinc-100">{title}</h4>
    <p class="mt-0.5 text-xs text-slate-500 dark:text-zinc-400">{description}</p>
  </div>
{/snippet}

{#if open}
  <div
    class="fixed inset-0 z-50 flex items-center justify-center p-4"
    role="dialog"
    aria-modal="true"
    aria-label={isEdit ? "Edit dynamic route" : "Add dynamic route"}
  >
    <button
      type="button"
      aria-label="Close modal"
      onclick={onclose}
      class="fixed inset-0 bg-slate-950/50 backdrop-blur-[1px] dark:bg-black/70"
    ></button>

    <div
      class="relative z-10 flex max-h-[min(90vh,52rem)] w-full max-w-xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-zinc-800 dark:bg-zinc-900"
    >
      <div
        class="flex shrink-0 items-start justify-between gap-4 border-b border-slate-200 px-6 py-4 dark:border-zinc-800"
      >
        <div class="min-w-0">
          <h3 class="truncate text-sm font-semibold text-slate-900 dark:text-zinc-100">
            {#if isEdit}
              Edit route <span class="font-mono">{editRoute?.name}</span>
            {:else}
              Add dynamic route
            {/if}
          </h3>
          <p class="mt-0.5 text-xs text-slate-500 dark:text-zinc-400">
            {isEdit
              ? "Changes take effect as soon as you save."
              : "Expose an overlay service on a local listener."}
          </p>
        </div>
        <button type="button" onclick={onclose} aria-label="Close" class="btn-icon -mt-1 -mr-2">
          <svg
            class="h-4 w-4"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
          >
            <path d="M18 6L6 18M6 6l12 12" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
        </button>
      </div>

      <form onsubmit={handleSubmit} class="flex min-h-0 flex-1 flex-col">
        <div
          class="min-h-0 flex-1 divide-y divide-slate-200/70 overflow-y-auto px-6 dark:divide-zinc-800"
        >
          {#if submitError}
            <div class="py-4">
              <div
                role="alert"
                class="rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900 dark:bg-red-950/60 dark:text-red-300"
              >
                {submitError}
              </div>
            </div>
          {/if}

          <!-- Identity -->
          <section class="py-5">
            <div class="grid gap-3 sm:grid-cols-2">
              <label class="block">
                {@render fieldLabel("Route name", isEdit ? "Cannot be changed" : undefined)}
                <input
                  bind:value={name}
                  required
                  disabled={isEdit}
                  placeholder="grafana-temp"
                  class="field"
                />
              </label>
              <label class="block">
                {@render fieldLabel("Protocol")}
                <select bind:value={protocol} class="field field-select">
                  <option value="tcp">tcp</option>
                  <option value="udp">udp</option>
                  <option value="http">http</option>
                  <option value="grpc">grpc</option>
                  <option value="tls-passthrough">tls-passthrough</option>
                </select>
              </label>
            </div>
          </section>

          <!-- Listener -->
          <section class="py-5">
            {@render sectionHeader("Listener", "Where clients connect and who is allowed in.")}
            <div class="grid gap-3 sm:grid-cols-[7.5rem_minmax(0,1fr)]">
              <label class="block">
                {@render fieldLabel("Port")}
                <input
                  type="number"
                  bind:value={port}
                  min="1"
                  max="65535"
                  required
                  class="field tabular-nums"
                />
              </label>
              <label class="block">
                {@render fieldLabel(
                  "Allowed source CIDRs",
                  isEdit ? "Leave blank to inherit cell defaults" : "Comma-separated",
                )}
                <input
                  bind:value={sourceCidr}
                  required={!isEdit}
                  placeholder="192.168.10.0/24"
                  class="field"
                />
              </label>
            </div>

            {#if isL7Form}
              <div class="mt-3 grid gap-3 sm:grid-cols-2">
                <label class="block {protocol === 'grpc' ? 'sm:col-span-2' : ''}">
                  {@render fieldLabel("Virtual host", "Optional")}
                  <input bind:value={hostHeader} placeholder="app.example.com" class="field" />
                </label>
                {#if protocol === "http"}
                  <label class="block">
                    {@render fieldLabel("Path prefixes", "Optional")}
                    <input bind:value={pathPrefixes} placeholder="/api, /v2" class="field" />
                  </label>
                {/if}
              </div>
              {#if protocol === "http" && pathPrefixes.trim()}
                <label
                  class="mt-3 flex items-center gap-2 text-xs text-slate-600 dark:text-zinc-300"
                >
                  <input
                    type="checkbox"
                    bind:checked={stripPathPrefix}
                    class="h-4 w-4 shrink-0 cursor-pointer rounded border-slate-300 accent-sky-600 dark:border-zinc-700"
                  />
                  Strip the matched prefix before forwarding upstream
                </label>
              {/if}
            {:else if protocol === "tls-passthrough"}
              <label class="mt-3 block">
                {@render fieldLabel("Allowed SNI hosts", "Required")}
                <input bind:value={sniHosts} required placeholder="app.example.com" class="field" />
              </label>
            {/if}
          </section>

          <!-- Upstream -->
          <section class="py-5">
            {@render sectionHeader(
              "Overlay upstream",
              "The service on the overlay network that receives traffic.",
            )}
            {#if peers.length > 0}
              <label class="mb-3 block">
                {@render fieldLabel("Discovered peer", "Fills the host field")}
                <select
                  onchange={selectPeer}
                  aria-label="Pick discovered overlay peer"
                  class="field field-select"
                >
                  <option value="">Choose a peer…</option>
                  {#each peers as peer (peer.name)}
                    {@const addr = peer.target || peer.ips[0] || peer.name}
                    <option value={addr}>
                      {peer.name} ({addr}){peer.static
                        ? " [static]"
                        : peer.online
                          ? ""
                          : " [offline]"}
                    </option>
                  {/each}
                </select>
              </label>
            {/if}
            <div class="grid grid-cols-[minmax(0,1fr)_6.5rem] gap-3">
              <label class="block">
                {@render fieldLabel("Host")}
                <input
                  bind:value={upstreamHost}
                  required
                  placeholder="service.tail1234.ts.net"
                  class="field"
                />
              </label>
              <label class="block">
                {@render fieldLabel("Port")}
                <input
                  type="number"
                  bind:value={upstreamPort}
                  min="1"
                  max="65535"
                  required
                  class="field tabular-nums"
                />
              </label>
            </div>
          </section>

          <!-- Inbound Auth (new routes only; edits preserve existing auth config) -->
          {#if !isEdit}
            <section class="py-5">
              {@render sectionHeader(
                "Inbound authentication",
                "Explicitly choose how callers authenticate to this route.",
              )}
              <label class="block">
                {@render fieldLabel("Authentication mode", "Required")}
                <select bind:value={authForm.authMode} required class="field field-select">
                  <option value="">Select authentication mode…</option>
                  {#if isL7Form}
                    {#if protocol === "http" && oidcClients.length > 0}
                      <option value="oidc">oidc — Instance-level OIDC client</option>
                    {/if}
                    {#if trustedHeader}
                      <option value="trustedHeader">
                        trustedHeader — Verified reverse-proxy identity header
                      </option>
                    {/if}
                  {/if}
                  <option value="none">none — Unauthenticated (source CIDRs only)</option>
                </select>
              </label>

              {#if authForm.authMode === "trustedHeader"}
                <p class="mt-3 text-sm">
                  Uses the configured proxy and {trustedHeader?.userHeader} header.
                </p>
              {:else if authForm.authMode === "oidc"}
                <div class="mt-3 grid gap-3 sm:grid-cols-2">
                  <label class="block">
                    {@render fieldLabel("OIDC client", "Required")}
                    <select bind:value={authForm.oidcClientRef} required class="field field-select">
                      <option value="">Select OIDC client…</option>
                      {#each oidcClients as client}
                        <option value={client}>{client}</option>
                      {/each}
                    </select>
                  </label>
                </div>
                <div class="mt-3 grid gap-3 sm:grid-cols-3">
                  <label class="block">
                    {@render fieldLabel("Allowed emails", "Optional")}
                    <input
                      bind:value={authForm.oidcAllowedEmails}
                      placeholder="alice@example.com"
                      class="field"
                    />
                  </label>
                  <label class="block">
                    {@render fieldLabel("Allowed domains", "Optional")}
                    <input
                      bind:value={authForm.oidcAllowedDomains}
                      placeholder="example.com"
                      class="field"
                    />
                  </label>
                  <label class="block">
                    {@render fieldLabel("Allowed groups", "Optional")}
                    <input
                      bind:value={authForm.oidcAllowedGroups}
                      placeholder="ops, sre"
                      class="field"
                    />
                  </label>
                </div>
              {:else if authForm.authMode === "none"}
                <div
                  role="alert"
                  class="mt-3 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2.5 text-xs text-amber-900 dark:border-amber-800 dark:bg-amber-950/50 dark:text-amber-200"
                >
                  <p class="font-medium">Unauthenticated route warning</p>
                  <p class="mt-1">
                    Callers matching the allowed source CIDRs will reach the upstream without
                    application authentication. Public bindings with
                    <code class="font-mono">auth.mode: none</code> are rejected unless
                    <code class="font-mono">spec.ui.allowUnauthenticatedDynamicRoutes: true</code>
                    is configured.
                  </p>
                </div>
                <label
                  class="mt-3 flex items-start gap-2 text-xs text-slate-700 dark:text-zinc-300"
                >
                  <input
                    type="checkbox"
                    bind:checked={authForm.confirmUnauthenticated}
                    required
                    class="mt-0.5 h-4 w-4 shrink-0 cursor-pointer rounded border-slate-300 accent-amber-600 dark:border-zinc-700"
                  />
                  <span>
                    I confirm this route should accept unauthenticated connections within the listed
                    source CIDRs.
                  </span>
                </label>
              {/if}
            </section>
          {/if}

          <!-- Rate limit (L7 only) -->
          {#if isL7Form}
            <section class="py-5">
              {@render sectionHeader(
                "Rate limit",
                "Optional. Leave requests per second empty to disable.",
              )}
              <div class="grid grid-cols-2 gap-3">
                <label class="block">
                  {@render fieldLabel("Requests / second")}
                  <input
                    type="number"
                    step="any"
                    min="0"
                    bind:value={rateRps}
                    placeholder="20"
                    class="field tabular-nums"
                  />
                </label>
                <label class="block">
                  {@render fieldLabel("Burst")}
                  <input
                    type="number"
                    min="1"
                    bind:value={rateBurst}
                    placeholder="10"
                    class="field tabular-nums"
                  />
                </label>
              </div>
            </section>
          {/if}
        </div>

        <div
          class="flex shrink-0 items-center justify-end gap-2 border-t border-slate-200 bg-slate-50/70 px-6 py-3.5 dark:border-zinc-800 dark:bg-zinc-950/40"
        >
          <button type="button" onclick={onclose} class="btn btn-lg btn-secondary">Cancel</button>
          <button type="submit" disabled={submitting} class="btn btn-lg btn-primary min-w-[7.5rem]">
            {submitting ? "Saving…" : isEdit ? "Update Route" : "Save Route"}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}
