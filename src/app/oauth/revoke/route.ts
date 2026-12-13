import { getEnv } from "@/lib/cloudflare";
import { allowOAuthAttempt } from "@/lib/auth/rate-limit";
import { revokeToken } from "@/lib/oauth/service";
import { oauthErrorResponse, oauthJson, oauthPreflight, readOAuthParams } from "@/lib/oauth/http";

// RFC 7009 revocation: answers 200 whether or not the token was known.
export async function POST(request: Request) {
	const env = getEnv();
	if (!(await allowOAuthAttempt(env, request, "revoke"))) return oauthJson({ error: "slow_down", error_description: "Too many requests" }, 429);
	try {
		const params = await readOAuthParams(request);
		const token = params.get("token");
		if (token) await revokeToken(env, token, params.get("client_id"));
		return oauthJson({});
	} catch (error) {
		return oauthErrorResponse(error);
	}
}
export const OPTIONS = oauthPreflight;
export const dynamic = "force-dynamic";
