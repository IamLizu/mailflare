import { z } from "zod";
import { getDb } from "@/db";
import { getEnv } from "@/lib/cloudflare";
import { getCurrentUser } from "@/lib/auth/cookies";
import { hasValidSessionMutationOrigin } from "@/lib/auth/origin";
import { getSessionTokenFromRequestHeaders } from "@/lib/auth/session";
import { consumeStepUpGrant } from "@/lib/auth/webauthn/grants";
import { authError } from "@/lib/http/auth-error";
import { getMailboxAccessLevel } from "@/lib/mailboxes/access";
import { findClient, issueAuthorizationCode, OAuthError, oauthOrigin } from "@/lib/oauth/service";
import { MCP_OAUTH_SCOPES, isAcceptedResource, isValidCodeChallenge, matchRedirectUri, scopesNeedMailbox, withRedirectParams } from "@/lib/oauth/utils";

const schema = z.object({
	clientId: z.string().min(1).max(200),
	redirectUri: z.string().min(1).max(2000),
	state: z.string().max(2000).nullable(),
	codeChallenge: z.string().max(200),
	resource: z.string().max(2000).nullable(),
	decision: z.enum(["allow", "deny"]),
	scopes: z.array(z.enum(MCP_OAUTH_SCOPES)).max(MCP_OAUTH_SCOPES.length),
	mailboxIds: z.array(z.string().min(1).max(100)).max(30),
	stepUpToken: z.string().min(8).max(200).optional(),
});

/** The consent screen's answer: a redirect back to the client with a code, or with access_denied. */
export async function POST(request: Request) {
	const env = getEnv();
	const user = await getCurrentUser(env, request);
	if (!user || user.disabled) return Response.json({ error: "Unauthorized" }, { status: 401 });
	if (!hasValidSessionMutationOrigin(request)) return Response.json({ error: "Invalid origin" }, { status: 403 });
	const parsed = schema.safeParse(await request.json().catch(() => null));
	if (!parsed.success) return Response.json({ error: "Invalid request" }, { status: 400 });
	const input = parsed.data;
	const origin = oauthOrigin(env, request);

	// Everything the page checked is checked again: the browser could have sent anything.
	let client;
	try {
		client = await findClient(env, input.clientId);
	} catch (error) {
		return Response.json({ error: error instanceof OAuthError ? error.description : "Unknown client" }, { status: 400 });
	}
	if (!client) return Response.json({ error: "Unknown client" }, { status: 400 });
	const redirectUri = matchRedirectUri(input.redirectUri, client.redirectUris);
	if (!redirectUri || redirectUri !== input.redirectUri) return Response.json({ error: "Invalid redirect address" }, { status: 400 });
	if (!isValidCodeChallenge(input.codeChallenge) || !isAcceptedResource(input.resource, origin)) return Response.json({ error: "Invalid request" }, { status: 400 });
	const state = input.state ?? undefined;

	if (input.decision === "deny") {
		return Response.json({ redirect: withRedirectParams(redirectUri, { error: "access_denied", error_description: "The user denied access", state, iss: origin }) });
	}

	const scopes = [...new Set(input.scopes)];
	if (!scopes.length) return Response.json({ error: "Choose at least one permission" }, { status: 400 });
	const needsMailbox = scopesNeedMailbox(scopes);
	const mailboxIds = needsMailbox ? [...new Set(input.mailboxIds)] : [];
	if (needsMailbox && !mailboxIds.length) return Response.json({ error: "Choose at least one mailbox for mail permissions" }, { status: 400 });
	const db = getDb(env);
	for (const mailboxId of mailboxIds) if (!(await getMailboxAccessLevel(db, user, mailboxId))?.canRead) return Response.json({ error: "Mailbox not found" }, { status: 403 });

	// Same rule as creating an MCP key by hand: anything that reaches mail needs a fresh confirmation.
	if (needsMailbox) {
		const sessionToken = getSessionTokenFromRequestHeaders(request);
		if (!input.stepUpToken || !sessionToken) return authError("verification_required", 400);
		if (!(await consumeStepUpGrant(env, { token: input.stepUpToken, userId: user.id, sessionToken, action: "api_key.create" }))) return authError("verification_required", 401);
	}

	const code = await issueAuthorizationCode(env, {
		clientId: client.id,
		userId: user.id,
		redirectUri,
		codeChallenge: input.codeChallenge,
		resource: input.resource,
		scopes,
		mailboxIds,
	});
	return Response.json({ redirect: withRedirectParams(redirectUri, { code, state, iss: origin }) });
}
