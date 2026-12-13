import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { getDb } from "@/db";
import { getEnv } from "@/lib/cloudflare";
import { getUserFromSession, SESSION_COOKIE } from "@/lib/auth/session";
import { listAccessibleMailboxes } from "@/lib/mailboxes/access";
import { findClient, OAuthError, oauthOrigin } from "@/lib/oauth/service";
import {
	DEFAULT_OAUTH_SCOPES,
	isAcceptedResource,
	isValidCodeChallenge,
	matchRedirectUri,
	parseScopeParam,
	redirectDisplayHost,
	withRedirectParams,
} from "@/lib/oauth/utils";
import { authPageMetadata } from "../../auth-metadata";
import { OAuthConsent, OAuthRequestError } from "./consent-client";

export const dynamic = "force-dynamic";

export const generateMetadata = () => authPageMetadata("auth.signIn");

type Params = Record<string, string | string[] | undefined>;

function single(params: Params, name: string): string | null {
	const value = params[name];
	return typeof value === "string" ? value : null;
}

/** OAuth 2.1 authorization endpoint for MCP clients (MCP authorization spec). */
export default async function OAuthAuthorizePage({ searchParams }: { searchParams: Promise<Params> }) {
	const params = await searchParams;
	const env = getEnv();
	const headerStore = await headers();
	const host = headerStore.get("x-forwarded-host")?.split(",")[0]?.trim() || headerStore.get("host") || "localhost";
	const protocol = headerStore.get("x-forwarded-proto")?.split(",")[0]?.trim() || (host.startsWith("localhost") ? "http" : "https");
	const origin = oauthOrigin(env, new Request(`${protocol}://${host}/oauth/authorize`));

	// Errors about the client or redirect URI are shown here, never sent to an unverified redirect (RFC 6749 §4.1.2.1).
	let client;
	try {
		client = await findClient(env, single(params, "client_id"));
	} catch (error) {
		return <OAuthRequestError message={error instanceof OAuthError ? error.description : "The client could not be verified"} />;
	}
	if (!client) return <OAuthRequestError message="Unknown client. Ask the app to connect again." />;
	const redirectUri = matchRedirectUri(single(params, "redirect_uri"), client.redirectUris);
	if (!redirectUri) return <OAuthRequestError message="The redirect address does not match the client's registration." />;

	const state = single(params, "state");
	const fail = (error: string, description: string) => redirect(withRedirectParams(redirectUri, { error, error_description: description, state: state ?? undefined, iss: origin }));
	if (single(params, "response_type") !== "code") fail("unsupported_response_type", "Only response_type=code is supported");
	const codeChallenge = single(params, "code_challenge");
	if (single(params, "code_challenge_method") !== "S256" || !isValidCodeChallenge(codeChallenge)) fail("invalid_request", "PKCE with code_challenge_method=S256 is required");
	const resource = single(params, "resource");
	if (!isAcceptedResource(resource, origin)) fail("invalid_target", "resource must be this server's /mcp endpoint");

	const cookieStore = await cookies();
	const user = await getUserFromSession(env, cookieStore.get(SESSION_COOKIE)?.value);
	if (!user || user.disabled) {
		const query = new URLSearchParams();
		for (const [key, value] of Object.entries(params)) if (typeof value === "string") query.set(key, value);
		redirect(`/login?next=${encodeURIComponent(`/oauth/authorize?${query.toString()}`)}`);
	}

	const requested = parseScopeParam(single(params, "scope"));
	const mailboxes = (await listAccessibleMailboxes(getDb(env), user)).map((mailbox) => ({ id: mailbox.id, address: `${mailbox.localPart}@${mailbox.hostname}` }));

	return (
		<OAuthConsent
			request={{ clientId: client.id, redirectUri, state, codeChallenge: codeChallenge!, resource }}
			clientName={client.name}
			redirectHost={redirectDisplayHost(redirectUri)}
			email={user.email}
			mailboxes={mailboxes}
			initialScopes={requested.length ? requested : DEFAULT_OAUTH_SCOPES}
		/>
	);
}
