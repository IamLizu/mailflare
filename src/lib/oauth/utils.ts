/**
 * Pure OAuth 2.1 helpers for MCP sign-in (MCP authorization spec, RFC 6749/7591/7636/8414/8707/9728).
 * Nothing here touches the database or the network, so tests can import it directly.
 */

export const MCP_OAUTH_SCOPES = ["mcp:read", "mcp:draft", "mcp:organize", "mcp:request-send", "mcp:calendar-read", "mcp:calendar-write"] as const;
export type McpOAuthScope = (typeof MCP_OAUTH_SCOPES)[number];

/** Scopes ticked on the consent screen when the client asks for none (or only unknown ones). */
export const DEFAULT_OAUTH_SCOPES: McpOAuthScope[] = ["mcp:read", "mcp:draft"];

export const ACCESS_TOKEN_TTL_SECONDS = 60 * 60;
export const REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;
export const AUTHORIZATION_CODE_TTL_SECONDS = 5 * 60;
/** How long a fetched client ID metadata document is trusted before it is read again. */
export const CLIENT_METADATA_TTL_SECONDS = 24 * 60 * 60;

export const ACCESS_TOKEN_PREFIX = "mfo_";
export const REFRESH_TOKEN_PREFIX = "mfr_";

export const MAX_REDIRECT_URIS = 10;
export const MAX_REDIRECT_URI_LENGTH = 2000;
export const MAX_CLIENT_NAME_LENGTH = 80;
/** Client IDs are a primary key, which MySQL stores as VARCHAR(191). */
export const MAX_CLIENT_ID_LENGTH = 180;

const PKCE_VERIFIER = /^[A-Za-z0-9\-._~]{43,128}$/;
const PKCE_CHALLENGE = /^[A-Za-z0-9\-_]{43}$/;
const BLOCKED_SCHEMES = new Set(["javascript:", "data:", "file:", "vbscript:", "about:", "blob:", "filesystem:", "ws:", "wss:", "ftp:"]);
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

export function isMcpOAuthScope(value: string): value is McpOAuthScope {
	return (MCP_OAUTH_SCOPES as readonly string[]).includes(value);
}

/** Space-separated `scope` parameter → known MCP scopes, in canonical order. */
export function parseScopeParam(scope: string | null | undefined): McpOAuthScope[] {
	const requested = new Set((scope ?? "").split(/\s+/).filter(Boolean));
	return MCP_OAUTH_SCOPES.filter((value) => requested.has(value));
}

/** A scope list needs mailboxes unless it only touches the calendar. */
export function scopesNeedMailbox(scopes: readonly string[]): boolean {
	return scopes.some((scope) => !scope.startsWith("mcp:calendar-"));
}

export function base64UrlEncode(bytes: ArrayBuffer | Uint8Array): string {
	const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
	let binary = "";
	for (const byte of view) binary += String.fromCharCode(byte);
	return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function isValidCodeChallenge(challenge: string | null | undefined): challenge is string {
	return !!challenge && PKCE_CHALLENGE.test(challenge);
}

/** RFC 7636 S256: BASE64URL(SHA256(ASCII(code_verifier))) must equal the stored challenge. */
export async function verifyPkce(verifier: string | null | undefined, challenge: string): Promise<boolean> {
	if (!verifier || !PKCE_VERIFIER.test(verifier)) return false;
	const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
	const computed = base64UrlEncode(digest);
	if (computed.length !== challenge.length) return false;
	let diff = 0;
	for (let index = 0; index < computed.length; index += 1) diff |= computed.charCodeAt(index) ^ challenge.charCodeAt(index);
	return diff === 0;
}

function isLoopback(url: URL): boolean {
	return url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname);
}

/**
 * Redirect URIs a client may register: https, http on a loopback address (native apps, RFC 8252 §7.3),
 * or a private-use scheme such as `cursor://` (RFC 8252 §7.1). Never a fragment, credentials or script scheme.
 */
export function validateRedirectUri(value: unknown): string | null {
	if (typeof value !== "string" || !value || value.length > MAX_REDIRECT_URI_LENGTH) return null;
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		return null;
	}
	if (url.hash || url.username || url.password) return null;
	if (BLOCKED_SCHEMES.has(url.protocol)) return null;
	if (url.protocol === "https:") return url.hostname ? value : null;
	if (url.protocol === "http:") return isLoopback(url) ? value : null;
	// Private-use scheme: letters, digits, "+", "-", "." per RFC 3986.
	return /^[a-z][a-z0-9+.-]*:$/i.test(url.protocol) ? value : null;
}

/**
 * Whether the redirect_uri of a request matches one the client registered. Exact string match,
 * except that a loopback URI may use any port (RFC 8252 §7.3).
 */
export function matchRedirectUri(requested: string | null | undefined, registered: readonly string[]): string | null {
	if (!requested) return registered.length === 1 ? registered[0]! : null;
	if (registered.includes(requested)) return requested;
	let url: URL;
	try {
		url = new URL(requested);
	} catch {
		return null;
	}
	if (!isLoopback(url)) return null;
	for (const candidate of registered) {
		try {
			const known = new URL(candidate);
			if (isLoopback(known) && known.hostname === url.hostname && known.pathname === url.pathname && known.search === url.search) return requested;
		} catch {
			// ignore malformed stored URIs
		}
	}
	return null;
}

/** Appends OAuth response parameters to a redirect URI, keeping its own query. */
export function withRedirectParams(redirectUri: string, params: Record<string, string | undefined>): string {
	const url = new URL(redirectUri);
	for (const [key, value] of Object.entries(params)) if (value !== undefined) url.searchParams.set(key, value);
	return url.toString();
}

/** The host shown on the consent screen so the user can see where the code goes. */
export function redirectDisplayHost(redirectUri: string): string {
	try {
		const url = new URL(redirectUri);
		return url.host || `${url.protocol}//`;
	} catch {
		return redirectUri;
	}
}

/** A client ID that is itself a metadata document URL (MCP Client ID Metadata Documents). */
export function isMetadataClientId(clientId: string): boolean {
	if (clientId.length > MAX_CLIENT_ID_LENGTH || !clientId.startsWith("https://")) return false;
	try {
		const url = new URL(clientId);
		return url.protocol === "https:" && !!url.hostname && url.pathname !== "/" && !url.hash && !url.username && !url.password;
	} catch {
		return false;
	}
}

export function cleanClientName(value: unknown, fallback: string): string {
	const name = typeof value === "string" ? value.replace(/[\u0000-\u001f\u007f]/g, "").trim() : "";
	return (name || fallback).slice(0, MAX_CLIENT_NAME_LENGTH);
}

/** The canonical MCP resource for this server: `<origin>/mcp`. */
export function mcpResourceUrl(origin: string): string {
	return `${origin}/mcp`;
}

/** RFC 8707 `resource` must name this server's MCP endpoint when a client sends one. */
export function isAcceptedResource(resource: string | null | undefined, origin: string): boolean {
	if (!resource) return true;
	const expected = mcpResourceUrl(origin);
	return resource === expected || resource === `${expected}/` || resource === origin || resource === `${origin}/`;
}

export function protectedResourceMetadata(origin: string) {
	return {
		resource: mcpResourceUrl(origin),
		authorization_servers: [origin],
		scopes_supported: [...MCP_OAUTH_SCOPES],
		bearer_methods_supported: ["header"],
		resource_name: "Mailflare MCP",
	};
}

export function authorizationServerMetadata(origin: string) {
	return {
		issuer: origin,
		authorization_endpoint: `${origin}/oauth/authorize`,
		token_endpoint: `${origin}/oauth/token`,
		registration_endpoint: `${origin}/oauth/register`,
		revocation_endpoint: `${origin}/oauth/revoke`,
		scopes_supported: [...MCP_OAUTH_SCOPES],
		response_types_supported: ["code"],
		response_modes_supported: ["query"],
		grant_types_supported: ["authorization_code", "refresh_token"],
		token_endpoint_auth_methods_supported: ["none"],
		revocation_endpoint_auth_methods_supported: ["none"],
		code_challenge_methods_supported: ["S256"],
		// Not advertised: fetching a client's metadata URL from a Worker can be refused by that site's
		// bot protection, as seen with claude.ai, so clients use registration instead.
		// A client that sends a metadata URL anyway is still tried (findClient).
		client_id_metadata_document_supported: false,
	};
}

/** `WWW-Authenticate` for a 401 from /mcp, pointing clients at the resource metadata (RFC 9728 §5.1). */
export function mcpChallengeHeader(origin: string): string {
	return `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"`;
}

/**
 * The only place the login page may send a user back to: this server's own authorize screen.
 * Anything else falls back to the normal landing page, so `next` can never become an open redirect.
 */
export function safeOAuthReturnPath(next: string | null | undefined): string | null {
	if (!next || next.length > 4000 || !next.startsWith("/oauth/authorize?")) return null;
	if (next.includes("\\") || next.startsWith("//")) return null;
	return next;
}

export const OAUTH_CORS_HEADERS: Record<string, string> = {
	"Access-Control-Allow-Origin": "*",
	"Access-Control-Allow-Methods": "GET, POST, OPTIONS",
	"Access-Control-Allow-Headers": "Authorization, Content-Type, MCP-Protocol-Version",
	"Access-Control-Max-Age": "86400",
};
