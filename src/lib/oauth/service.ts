import { and, eq, isNull, lt } from "drizzle-orm";
import { nanoid } from "nanoid";
import { getDb, type AppDatabase } from "@/db";
import { agentSendApprovals, apiKeys, mcpKeyMailboxes, oauthClients, oauthCodes, oauthTokens, users } from "@/db/schema";
import { generateApiKey, hashApiKey, scopesToJson } from "@/lib/api-keys";
import { newId } from "@/lib/ids";
import { getMailboxAccessLevel } from "@/lib/mailboxes/access";
import { publicFetch } from "@/lib/security/public-fetch";
import {
	ACCESS_TOKEN_PREFIX,
	ACCESS_TOKEN_TTL_SECONDS,
	AUTHORIZATION_CODE_TTL_SECONDS,
	CLIENT_METADATA_TTL_SECONDS,
	MAX_REDIRECT_URIS,
	REFRESH_TOKEN_PREFIX,
	REFRESH_TOKEN_TTL_SECONDS,
	cleanClientName,
	isMcpOAuthScope,
	isMetadataClientId,
	scopesNeedMailbox,
	validateRedirectUri,
	verifyPkce,
	type McpOAuthScope,
} from "./utils";
import type { OAuthClient, OAuthTokenResponse } from "./types";

/** Writes and credential checks go to the primary, like API key authentication. */
function primaryDb(env: CloudflareEnv): AppDatabase {
	return getDb({ DB: env.DB_PRIMARY ?? env.DB });
}

/** The issuer and resource origin: APP_URL when set (the public address), else the request's own. */
export function oauthOrigin(env: CloudflareEnv, request: Request): string {
	const configured = env.APP_URL?.trim();
	if (configured) {
		try {
			return new URL(configured).origin;
		} catch {
			// a malformed APP_URL falls back to the request
		}
	}
	return new URL(request.url).origin;
}

export class OAuthError extends Error {
	constructor(readonly code: string, readonly description: string, readonly status = 400) {
		super(description);
	}
}

function parseUris(value: string): string[] {
	try {
		const parsed = JSON.parse(value) as unknown;
		return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === "string") : [];
	} catch {
		return [];
	}
}

function toClient(row: typeof oauthClients.$inferSelect): OAuthClient {
	return { id: row.id, name: row.name, redirectUris: parseUris(row.redirectUris), clientUri: row.clientUri };
}

function validRedirectList(value: unknown): string[] | null {
	if (!Array.isArray(value) || value.length === 0 || value.length > MAX_REDIRECT_URIS) return null;
	const uris: string[] = [];
	for (const item of value) {
		const uri = validateRedirectUri(item);
		if (!uri) return null;
		uris.push(uri);
	}
	return [...new Set(uris)];
}

/** RFC 7591 dynamic registration. Every client is public (PKCE, no secret). */
export async function registerClient(env: CloudflareEnv, body: Record<string, unknown>): Promise<OAuthClient> {
	const redirectUris = validRedirectList(body.redirect_uris);
	if (!redirectUris) throw new OAuthError("invalid_redirect_uri", "redirect_uris must list https, loopback or app-scheme URIs");
	const grantTypes = body.grant_types;
	if (grantTypes !== undefined && (!Array.isArray(grantTypes) || !grantTypes.includes("authorization_code"))) {
		throw new OAuthError("invalid_client_metadata", "grant_types must include authorization_code");
	}
	const responseTypes = body.response_types;
	if (responseTypes !== undefined && (!Array.isArray(responseTypes) || !responseTypes.includes("code"))) {
		throw new OAuthError("invalid_client_metadata", "response_types must include code");
	}
	const clientUri = typeof body.client_uri === "string" && body.client_uri.startsWith("https://") && body.client_uri.length <= 500 ? body.client_uri : null;
	const row = {
		id: `oac_${nanoid(24)}`,
		name: cleanClientName(body.client_name, "MCP client"),
		redirectUris: JSON.stringify(redirectUris),
		clientUri,
	};
	await primaryDb(env).insert(oauthClients).values(row);
	return toClient({ ...row, metadataFetchedAt: null, createdAt: new Date() });
}

const MAX_METADATA_BYTES = 16 * 1024;

/** Reads a client ID metadata document: an https URL whose JSON names itself as `client_id`. */
async function fetchClientMetadata(clientId: string): Promise<{ name: string; redirectUris: string[]; clientUri: string | null }> {
	let response: Response;
	try {
		response = await publicFetch(clientId, {
			headers: { Accept: "application/json" },
			redirect: "error",
			signal: AbortSignal.timeout(5000),
		});
	} catch (error) {
		console.warn("OAuth client metadata fetch failed", clientId, error);
		throw new OAuthError("invalid_client", "The client metadata document could not be read. Remove the connector and add it again.");
	}
	if (!response.ok) {
		console.warn("OAuth client metadata fetch refused", clientId, response.status, response.headers.get("cf-mitigated"));
		throw new OAuthError("invalid_client", `The client metadata document could not be read (HTTP ${response.status}). Remove the connector and add it again.`);
	}
	const declared = Number(response.headers.get("Content-Length") ?? "0");
	if (declared > MAX_METADATA_BYTES) throw new OAuthError("invalid_client", "The client metadata document is too large");
	const text = await response.text();
	if (text.length > MAX_METADATA_BYTES) throw new OAuthError("invalid_client", "The client metadata document is too large");
	let body: Record<string, unknown>;
	try {
		body = JSON.parse(text) as Record<string, unknown>;
	} catch {
		throw new OAuthError("invalid_client", "The client metadata document is not JSON");
	}
	if (body.client_id !== clientId) throw new OAuthError("invalid_client", "The client metadata document names a different client_id");
	const redirectUris = validRedirectList(body.redirect_uris);
	if (!redirectUris) throw new OAuthError("invalid_client", "The client metadata document has no usable redirect_uris");
	const clientUri = typeof body.client_uri === "string" && body.client_uri.startsWith("https://") && body.client_uri.length <= 500 ? body.client_uri : null;
	return { name: cleanClientName(body.client_name, new URL(clientId).hostname), redirectUris, clientUri };
}

/** A registered client, or a metadata-document client fetched (and cached for a day) on first use. */
export async function findClient(env: CloudflareEnv, clientId: string | null | undefined): Promise<OAuthClient | null> {
	if (!clientId || clientId.length > 200) return null;
	const db = primaryDb(env);
	const [row] = await db.select().from(oauthClients).where(eq(oauthClients.id, clientId)).limit(1);
	if (!isMetadataClientId(clientId)) return row ? toClient(row) : null;

	const fresh = row?.metadataFetchedAt && Date.now() - row.metadataFetchedAt.getTime() < CLIENT_METADATA_TTL_SECONDS * 1000;
	if (row && fresh) return toClient(row);
	const metadata = await fetchClientMetadata(clientId);
	const values = { name: metadata.name, redirectUris: JSON.stringify(metadata.redirectUris), clientUri: metadata.clientUri, metadataFetchedAt: new Date() };
	if (row) await db.update(oauthClients).set(values).where(eq(oauthClients.id, clientId));
	else await db.insert(oauthClients).values({ id: clientId, ...values }).onConflictDoUpdate({ target: oauthClients.id, set: values });
	return { id: clientId, ...metadata };
}

/** Stores a single-use code for what the user approved; the MCP key is only made when it is redeemed. */
export async function issueAuthorizationCode(env: CloudflareEnv, input: {
	clientId: string;
	userId: string;
	redirectUri: string;
	codeChallenge: string;
	resource: string | null;
	scopes: McpOAuthScope[];
	mailboxIds: string[];
}): Promise<string> {
	const db = primaryDb(env);
	await db.delete(oauthCodes).where(lt(oauthCodes.expiresAt, new Date()));
	const code = nanoid(43);
	await db.insert(oauthCodes).values({
		codeHash: await hashApiKey(code),
		clientId: input.clientId,
		userId: input.userId,
		redirectUri: input.redirectUri,
		codeChallenge: input.codeChallenge,
		resource: input.resource,
		scopes: JSON.stringify(input.scopes),
		mailboxIds: JSON.stringify(input.mailboxIds),
		expiresAt: new Date(Date.now() + AUTHORIZATION_CODE_TTL_SECONDS * 1000),
	});
	return code;
}

async function issueTokens(db: AppDatabase, keyId: string, clientId: string, scopes: string[]): Promise<OAuthTokenResponse> {
	const now = Date.now();
	await db.delete(oauthTokens).where(and(eq(oauthTokens.keyId, keyId), lt(oauthTokens.expiresAt, new Date(now))));
	const accessToken = `${ACCESS_TOKEN_PREFIX}${nanoid(43)}`;
	const refreshToken = `${REFRESH_TOKEN_PREFIX}${nanoid(43)}`;
	await db.insert(oauthTokens).values([
		{ tokenHash: await hashApiKey(accessToken), keyId, clientId, kind: "access", expiresAt: new Date(now + ACCESS_TOKEN_TTL_SECONDS * 1000) },
		{ tokenHash: await hashApiKey(refreshToken), keyId, clientId, kind: "refresh", expiresAt: new Date(now + REFRESH_TOKEN_TTL_SECONDS * 1000) },
	]);
	return { access_token: accessToken, token_type: "Bearer", expires_in: ACCESS_TOKEN_TTL_SECONDS, refresh_token: refreshToken, scope: scopes.join(" ") };
}

/** Ends a grant: its `mcp` key goes, its tokens cascade, and pending send requests are cancelled. */
async function revokeGrant(db: AppDatabase, keyId: string): Promise<void> {
	await db.update(agentSendApprovals).set({ status: "cancelled" }).where(and(eq(agentSendApprovals.requestKeyId, keyId), eq(agentSendApprovals.status, "pending")));
	await db.delete(apiKeys).where(and(eq(apiKeys.id, keyId), eq(apiKeys.kind, "mcp")));
}

function parseList(value: string): string[] {
	try {
		const parsed = JSON.parse(value) as unknown;
		return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === "string") : [];
	} catch {
		return [];
	}
}

/** grant_type=authorization_code: redeems the code once, creates the grant's `mcp` key and its first tokens. */
export async function redeemAuthorizationCode(env: CloudflareEnv, input: {
	code: string;
	clientId: string;
	redirectUri: string | null;
	codeVerifier: string | null;
}): Promise<OAuthTokenResponse> {
	const db = primaryDb(env);
	const codeHash = await hashApiKey(input.code);
	// Deleting first makes the code single-use even when two redemptions race.
	const [stored] = await db.delete(oauthCodes).where(eq(oauthCodes.codeHash, codeHash)).returning();
	if (!stored || stored.expiresAt.getTime() < Date.now()) throw new OAuthError("invalid_grant", "The authorization code is invalid or expired");
	if (stored.clientId !== input.clientId) throw new OAuthError("invalid_grant", "The authorization code was issued to another client");
	if (input.redirectUri !== null && input.redirectUri !== stored.redirectUri) throw new OAuthError("invalid_grant", "redirect_uri does not match the authorization request");
	if (!(await verifyPkce(input.codeVerifier, stored.codeChallenge))) throw new OAuthError("invalid_grant", "code_verifier does not match the code challenge");

	const client = await findClient(env, stored.clientId);
	if (!client) throw new OAuthError("invalid_client", "Unknown client", 401);
	const [user] = await db.select().from(users).where(eq(users.id, stored.userId)).limit(1);
	if (!user || user.disabled || user.deletedAt) throw new OAuthError("invalid_grant", "The account is not available");

	const scopes = parseList(stored.scopes).filter(isMcpOAuthScope);
	if (!scopes.length) throw new OAuthError("invalid_grant", "No permissions were granted");
	// Access may have changed in the minutes since consent: keep only mailboxes still readable.
	const mailboxIds: string[] = [];
	for (const mailboxId of parseList(stored.mailboxIds)) if ((await getMailboxAccessLevel(db, user, mailboxId))?.canRead) mailboxIds.push(mailboxId);
	if (scopesNeedMailbox(scopes) && !mailboxIds.length) throw new OAuthError("invalid_grant", "None of the approved mailboxes is available any more");

	// The key's own secret is never shown: the client only ever holds OAuth tokens.
	const { prefix, hash, sha256 } = await generateApiKey();
	const keyId = newId("key");
	await db.insert(apiKeys).values({ id: keyId, kind: "mcp", userId: user.id, name: `${client.name} (OAuth)`.slice(0, 100), prefix, keyHash: hash, keySha256: sha256, scopes: scopesToJson(scopes) });
	if (mailboxIds.length) await db.insert(mcpKeyMailboxes).values(mailboxIds.map((mailboxId) => ({ keyId, mailboxId })));
	return issueTokens(db, keyId, client.id, scopes);
}

type TokenRow = typeof oauthTokens.$inferSelect;

async function findToken(db: AppDatabase, token: string, kind: TokenRow["kind"]): Promise<TokenRow | null> {
	const [row] = await db.select().from(oauthTokens).where(and(eq(oauthTokens.tokenHash, await hashApiKey(token)), eq(oauthTokens.kind, kind))).limit(1);
	return row ?? null;
}

/**
 * grant_type=refresh_token with rotation: a refresh token works once. Presenting one that was already
 * used means it leaked or was replayed, so the whole grant is revoked (OAuth 2.1 §4.3.1).
 */
export async function refreshAccessToken(env: CloudflareEnv, input: { refreshToken: string; clientId: string }): Promise<OAuthTokenResponse> {
	const db = primaryDb(env);
	const row = await findToken(db, input.refreshToken, "refresh");
	if (!row || row.clientId !== input.clientId) throw new OAuthError("invalid_grant", "The refresh token is invalid");
	if (row.usedAt) {
		await revokeGrant(db, row.keyId);
		throw new OAuthError("invalid_grant", "The refresh token was already used; sign in again");
	}
	if (row.expiresAt.getTime() < Date.now()) throw new OAuthError("invalid_grant", "The refresh token has expired; sign in again");
	const claimed = await db.update(oauthTokens).set({ usedAt: new Date() }).where(and(eq(oauthTokens.tokenHash, row.tokenHash), isNull(oauthTokens.usedAt))).returning({ keyId: oauthTokens.keyId });
	if (!claimed.length) {
		await revokeGrant(db, row.keyId);
		throw new OAuthError("invalid_grant", "The refresh token was already used; sign in again");
	}
	const [key] = await db.select({ scopes: apiKeys.scopes }).from(apiKeys).where(and(eq(apiKeys.id, row.keyId), eq(apiKeys.kind, "mcp"))).limit(1);
	if (!key) throw new OAuthError("invalid_grant", "This connection was revoked; sign in again");
	return issueTokens(db, row.keyId, row.clientId, parseList(key.scopes));
}

/** RFC 7009: revoking either token ends the grant. Unknown tokens are not an error. */
export async function revokeToken(env: CloudflareEnv, token: string, clientId: string | null): Promise<void> {
	const db = primaryDb(env);
	const kind = token.startsWith(REFRESH_TOKEN_PREFIX) ? "refresh" : token.startsWith(ACCESS_TOKEN_PREFIX) ? "access" : null;
	if (!kind) return;
	const row = await findToken(db, token, kind);
	if (!row || (clientId && row.clientId !== clientId)) return;
	await revokeGrant(db, row.keyId);
}

/** The `mcp` key behind a live OAuth access token, for `/mcp` authentication. */
export async function keyIdForAccessToken(db: AppDatabase, token: string): Promise<string | null> {
	if (!token.startsWith(ACCESS_TOKEN_PREFIX) || token.length > 128) return null;
	const row = await findToken(db, token, "access");
	if (!row || row.expiresAt.getTime() < Date.now()) return null;
	return row.keyId;
}
