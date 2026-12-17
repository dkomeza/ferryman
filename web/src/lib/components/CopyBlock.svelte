<script lang="ts">
	// A read-only snippet with a copy button.
	let { text, label }: { text: string; label: string } = $props();
	let copied = $state(false);

	async function copy() {
		await navigator.clipboard.writeText(text);
		copied = true;
		setTimeout(() => (copied = false), 1500);
	}
</script>

<div class="mt-2">
	<div class="flex items-center justify-between">
		<span class="text-xs uppercase text-slate-500">{label}</span>
		<button onclick={copy} class="text-xs font-medium text-teal-700 hover:underline dark:text-teal-400">
			{copied ? 'Copied' : 'Copy'}
		</button>
	</div>
	<pre class="mt-1 overflow-x-auto rounded-md bg-slate-100 p-3 text-sm dark:bg-slate-800"><code>{text}</code></pre>
</div>
