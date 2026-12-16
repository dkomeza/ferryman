<script lang="ts">
	import { page } from '$app/state';
</script>

<h1 class="text-2xl font-semibold">{page.status}</h1>
<p class="mt-2 text-slate-600 dark:text-slate-400">{page.error?.message ?? 'Something went wrong.'}</p>
