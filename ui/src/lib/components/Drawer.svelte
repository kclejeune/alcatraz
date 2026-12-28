<script lang="ts">
  import type { Snippet } from "svelte";

  interface Props {
    /** Accessible name of the dialog. */
    label: string;
    /** Accessible name of the full-screen backdrop button. */
    backdropLabel: string;
    /** Extra classes for the scrolling body (vertical rhythm). */
    bodyClass?: string;
    onclose: () => void;
    header: Snippet;
    children: Snippet;
    footer?: Snippet;
  }

  let {
    label,
    backdropLabel,
    bodyClass = "space-y-6",
    onclose,
    header,
    children,
    footer,
  }: Props = $props();
</script>

<svelte:window onkeydown={(e) => e.key === "Escape" && onclose()} />

<div class="fixed inset-0 z-40 flex justify-end" role="dialog" aria-modal="true" aria-label={label}>
  <button
    type="button"
    aria-label={backdropLabel}
    onclick={onclose}
    class="fixed inset-0 bg-slate-950/40 backdrop-blur-[1px] dark:bg-black/60"
  ></button>

  <aside
    class="relative z-10 flex h-full w-full max-w-md flex-col border-l border-slate-200 bg-white shadow-2xl dark:border-zinc-800 dark:bg-zinc-900"
  >
    <div
      class="flex shrink-0 items-start justify-between gap-3 border-b border-slate-200 px-5 py-4 dark:border-zinc-800"
    >
      <div class="min-w-0">
        {@render header()}
      </div>
      <button type="button" onclick={onclose} aria-label="Close" class="btn-icon -mr-1.5">
        <svg class="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <path d="M18 6L6 18M6 6l12 12" stroke-linecap="round" stroke-linejoin="round" />
        </svg>
      </button>
    </div>

    <div class="flex-1 overflow-y-auto p-5 {bodyClass}">
      {@render children()}
    </div>

    {@render footer?.()}
  </aside>
</div>
