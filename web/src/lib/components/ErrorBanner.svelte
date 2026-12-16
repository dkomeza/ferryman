<script lang="ts">
	let { message }: { message: string | null } = $props();
</script>

{#if message}
	<p
		role="alert"
		class="mt-4 rounded-md border border-red-200 bg-red-50 px-4 py-2 text-sm text-red-800 dark:border-red-900 dark:bg-red-950 dark:text-red-200"
	>
		{message}
	</p>
{/if}
