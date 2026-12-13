import { getEnv } from "@/lib/cloudflare";
import { allowOAuthAttempt } from "@/lib/auth/rate-limit";
import { OAuthError, oauthOrigin, redeemAuthorizationCode, refreshAccessToken } from "@/lib/oauth/service";
import { oauthErrorResponse, oauthJson, oauthPreflight, readOAuthParams } from "@/lib/oauth/http";
import { isAcceptedResource } from "@/lib/oauth/utils";

// OAuth 2.1 token endpoint: authorization_code (with PKCE) and rotating refresh_token grants.
export async function POST(request: Request) {
	const env = getEnv();
	if (!(await allowOAuthAttempt(env, request, "token"))) return oauthJson({ error: "slow_down", error_description: "Too many token requests" }, 429);
	try {
		const params = await readOAuthParams(request);
		const clientId = params.get("client_id");
		if (!clientId) throw new OAuthError("invalid_client", "client_id is required", 401);
		if (!isAcceptedResource(params.get("resource"), oauthOrigin(env, request))) throw new OAuthError("invalid_target", "resource must be this server's /mcp endpoint");
		const grantType = params.get("grant_type");
		if (grantType === "authorization_code") {
			const code = params.get("code");
			if (!code) throw new OAuthError("invalid_request", "code is required");
			return oauthJson(await redeemAuthorizationCode(env, { code, clientId, redirectUri: params.get("redirect_uri"), codeVerifier: params.get("code_verifier") }));
		}
		if (grantType === "refresh_token") {
			const refreshToken = params.get("refresh_token");
			if (!refreshToken) throw new OAuthError("invalid_request", "refresh_token is required");
			return oauthJson(await refreshAccessToken(env, { refreshToken, clientId }));
		}
		throw new OAuthError("unsupported_grant_type", "Use authorization_code or refresh_token");
	} catch (error) {
		return oauthErrorResponse(error);
	}
}
export const OPTIONS = oauthPreflight;
export const dynamic = "force-dynamic";
