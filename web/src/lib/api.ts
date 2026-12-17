// Typed client for the dashboard JSON API (`/ui-api`, see src/ui_api.rs).

export class ApiError extends Error {
	constructor(
		public status: number,
		message: string
	) {
		super(message);
	}
}

// The session's CSRF token, set by the root layout from `GET /ui-api/session`.
let csrfToken = '';

async function call<T>(method: string, path: string, body?: unknown, f: typeof fetch = fetch): Promise<T> {
	// Page loads run in parallel with the layout's session load, so fetch the token first.
	if (!csrfToken && path !== '/session') await api.session(f);
	const headers: Record<string, string> = { 'x-ferryman-csrf': csrfToken };
	if (body !== undefined) headers['content-type'] = 'application/json';
	const res = await f(`/ui-api${path}`, {
		method,
		headers,
		body: body === undefined ? undefined : JSON.stringify(body)
	});
	if (res.status === 204) return undefined as T;
	const data = await res.json().catch(() => ({}));
	if (!res.ok) throw new ApiError(res.status, data.message ?? `${res.status} ${res.statusText}`);
	return data as T;
}

export interface Session {
	github_id: number;
	login: string;
	csrf_token: string;
}

export interface EnvironmentSummary {
	id: number;
	name: string;
	description: string;
	preset: string;
	frozen: boolean;
	identity: string | null;
	repos: number;
	active_keys: number;
}

export interface Environment {
	id: number;
	name: string;
	description: string;
	identity_id: number | null;
	preset: string;
	capabilities: Record<string, boolean>;
	git_rules: GitRules;
	extra_rules: ExtraRule[];
	max_body: number;
	max_push: number;
	route_reads: boolean;
	frozen: boolean;
	created_at: number;
	updated_at: number;
	repos: string[];
}

export interface GitRules {
	branches: string[];
	force_push: boolean;
	delete: boolean;
	tags: boolean;
	workflows: boolean;
}

export interface ExtraRule {
	effect: 'allow' | 'deny';
	kind: 'rest' | 'graphql';
	method: string | null;
	pattern: string;
}

export interface PolicyUpdate {
	identity_id: number | null;
	preset: string;
	capabilities: Record<string, boolean>;
	repos: string[];
	git_rules: GitRules;
	extra_rules: ExtraRule[];
	max_body: number;
	max_push: number;
	route_reads: boolean;
}

export interface Settings {
	agent_host: string;
	dashboard_host: string;
}

export interface Key {
	id: number;
	prefix: string;
	label: string;
	expires_at: number | null;
	revoked_at: number | null;
	last_used_at: number | null;
	created_at: number;
}

export interface CreatedKey {
	id: number;
	prefix: string;
	key: string;
	expires_at: number | null;
}

export interface LogRow {
	id: number;
	ts: number;
	environment: string | null;
	key_prefix: string | null;
	kind: string;
	method: string;
	path: string;
	operation: string | null;
	repo: string | null;
	status: number;
	decision: 'allow' | 'deny' | 'error';
	rule: string | null;
	latency_ms: number;
	pushed_refs: unknown;
}

export interface LogFilter {
	environment?: string;
	decision?: string;
	kind?: string;
	q?: string;
	before?: number;
}

export interface Stats {
	days: number;
	from_rollups: boolean;
	daily: { day: string; requests: number; denied: number; errors: number; pushes: number }[];
	by_environment: { environment: string; requests: number; denied: number }[];
	top_denied: { rule: string; count: number }[];
	latency_p50: number | null;
	latency_p95: number | null;
}

export interface RateLimit {
	resource: string;
	limit: number;
	remaining: number;
	used: number;
	/** Unix seconds. */
	reset: number;
	/** Unix milliseconds. */
	observed_at: number;
}

export interface InstallationLimits {
	identity: string;
	installation_id: number;
	account_login: string;
	suspended: boolean;
	resources: RateLimit[];
}

export interface Identity {
	id: number;
	app_id: number;
	slug: string;
	name: string;
	private_key_set: boolean;
	client_id: string | null;
	created_at: number;
	installations: {
		installation_id: number;
		account_login: string;
		account_type: string;
		repository_selection: string;
		suspended: boolean;
	}[];
}

const env = (name: string) => `/environments/${encodeURIComponent(name)}`;

export const api = {
	async session(f?: typeof fetch): Promise<Session | null> {
		try {
			const s = await call<Session>('GET', '/session', undefined, f);
			csrfToken = s.csrf_token;
			return s;
		} catch (e) {
			if (e instanceof ApiError && e.status === 401) return null;
			throw e;
		}
	},
	logout: () => call<void>('POST', '/logout'),
	environments: (f?: typeof fetch) => call<EnvironmentSummary[]>('GET', '/environments', undefined, f),
	environment: (name: string, f?: typeof fetch) => call<Environment>('GET', env(name), undefined, f),
	createEnvironment: (name: string, description: string) =>
		call<Environment>('POST', '/environments', { name, description }),
	updateEnvironment: (name: string, patch: { description?: string; frozen?: boolean }) =>
		call<Environment>('PATCH', env(name), patch),
	updatePolicy: (name: string, policy: PolicyUpdate) =>
		call<Environment>('PUT', `${env(name)}/policy`, policy),
	deleteEnvironment: (name: string) => call<void>('DELETE', env(name)),
	keys: (name: string, f?: typeof fetch) => call<Key[]>('GET', `${env(name)}/keys`, undefined, f),
	createKey: (name: string, label: string, expires_in_days: number | null) =>
		call<CreatedKey>('POST', `${env(name)}/keys`, { label, expires_in_days }),
	revokeKey: (name: string, id: number) => call<void>('DELETE', `${env(name)}/keys/${id}`),
	settings: (f?: typeof fetch) => call<Settings>('GET', '/settings', undefined, f),
	stats: (days: number, environment: string, f?: typeof fetch) =>
		call<Stats>(
			'GET',
			`/stats?${new URLSearchParams({ days: String(days), ...(environment ? { environment } : {}) })}`,
			undefined,
			f
		),
	rateLimits: (f?: typeof fetch) =>
		call<InstallationLimits[]>('GET', '/rate-limits', undefined, f),
	log: (filter: LogFilter, f?: typeof fetch) => {
		const params = new URLSearchParams();
		for (const [k, v] of Object.entries(filter)) if (v) params.set(k, String(v));
		return call<LogRow[]>('GET', `/log?${params}`, undefined, f);
	},
	identities: (f?: typeof fetch) => call<Identity[]>('GET', '/identities', undefined, f),
	registerIdentity: (app_id: number, slug: string, name: string, private_key_pem: string) =>
		call<{ id: number; installations: number }>('POST', '/identities', {
			app_id,
			slug,
			name,
			private_key_pem
		}),
	identityGithubSettings: (id: number) =>
		call<{ url: string }>('GET', `/identities/${id}/github-settings`),
	syncIdentity: (id: number) =>
		call<{ installations: number }>('POST', `/identities/${id}/sync`),
	identityManifest: (name: string, org: string) =>
		call<{ action_url: string; manifest: unknown }>('POST', '/identities/manifest', {
			name,
			org: org || undefined
		})
};

export function formatTime(unix: number | null): string {
	if (unix === null) return '—';
	return new Date(unix * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}
