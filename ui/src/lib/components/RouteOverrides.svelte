<script lang="ts">
  import type { RouteSummary } from "../api";

  let {
    route,
    onreset,
    pending,
  }: {
    route: RouteSummary;
    onreset: (name: string) => void;
    pending: boolean;
  } = $props();
</script>

{#if route.deploymentChange}
  <span class="chip chip-neutral">Check published port</span>
{/if}
{#if route.overridden && route.canToggle}
  <button
    type="button"
    class="btn btn-secondary"
    disabled={pending}
    onclick={(e) => {
      e.stopPropagation();
      onreset(route.name);
    }}
  >
    Reset override
  </button>
{/if}
