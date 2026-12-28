<script lang="ts">
  import type { CellStatusResponse } from "../api";
  let { status }: { status: CellStatusResponse } = $props();
  const local = (date: string) => new Date(date).toLocaleString();
</script>

{#if status.lifecycle}
  <section aria-label="Lifecycle" class="flex flex-wrap gap-3 text-xs">
    <strong>{status.lifecycle}</strong>
    {#if status.lastApplied}<span>Applied {local(status.lastApplied)}</span>{/if}
    {#if status.expiresAt}
      <span class:font-bold={Date.parse(status.expiresAt) - Date.now() < 3600000}>
        Expires {local(status.expiresAt)} ({status.deadlineSource}).
        {status.deadlineSource === "deadline.json"
          ? "Renew and restart to extend."
          : status.deadlineSource === "memory"
            ? "Restart for a new in-memory lifetime."
            : "Update the deployment deadline to extend."}
      </span>
    {/if}
    {#if status.auditFailures}
      <span role="alert">{status.auditFailures} audit writes failed</span>
    {/if}
  </section>
{/if}
