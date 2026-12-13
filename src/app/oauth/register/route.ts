import { getEnv } from "@/lib/cloudflare";
import { allowOAuthAttempt } from "@/lib/auth/rate-limit";
import { OAuthError, registerClient } from "@/lib/oauth/service";
import { oauthErrorResponse, oauthJson, oauthPreflight } from "@/lib/oauth/http";

// RFC 7591 dynamic client registration. Public clients only: PKCE replaces a client secret.
export async function POST(request: Request) {
	const env = getEnv();
	if (!(await allowOAuthAttempt(env, request, "register"))) return oauthJson({ error: "slow_down", error_description: "Too many registrations" }, 429);
	try {
		const text = await request.text();
		if (text.length > 16 * 1024) throw new OAuthError("invalid_client_metadata", "Registration request too large");
		let body: Record<string, unknown>;
		try {
			body = JSON.parse(text) as Record<string, unknown>;
		} catch {
			throw new OAuthError("invalid_client_metadata", "Registration must be a JSON object");
		}
		if (!body || typeof body !== "object" || Array.isArray(body)) throw new OAuthError("invalid_client_metadata", "Registration must be a JSON object");
		const client = await registerClient(env, body);
		return oauthJson({
			client_id: client.id,
			client_id_issued_at: Math.floor(Date.now() / 1000),
			client_name: client.name,
			redirect_uris: client.redirectUris,
			...(client.clientUri ? { client_uri: client.clientUri } : {}),
			grant_types: ["authorization_code", "refresh_token"],
			response_types: ["code"],
			token_endpoint_auth_method: "none",
		}, 201);
	} catch (error) {
		return oauthErrorResponse(error);
	}
}
export const OPTIONS = oauthPreflight;
export const dynamic = "force-dynamic";
