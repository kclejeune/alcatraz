<script lang="ts">
  interface Props {
    checked: boolean;
    disabled?: boolean;
    label: string;
    ontoggle: () => void;
  }

  let { checked, disabled = false, label, ontoggle }: Props = $props();
</script>

<button
  type="button"
  role="switch"
  aria-checked={checked}
  aria-label={label}
  {disabled}
  onclick={(e) => {
    e.stopPropagation();
    ontoggle();
  }}
  class="relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border-2 border-transparent transition-colors motion-reduce:transition-none focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-600 disabled:cursor-not-allowed disabled:opacity-40 {checked
    ? 'bg-emerald-600 dark:bg-emerald-500'
    : 'bg-slate-300 dark:bg-zinc-700'}"
>
  <span
    aria-hidden="true"
    class="pointer-events-none inline-block h-4 w-4 rounded-full bg-white shadow-sm ring-0 transition-transform motion-reduce:transition-none {checked
      ? 'translate-x-4'
      : 'translate-x-0'}"
  ></span>
</button>
