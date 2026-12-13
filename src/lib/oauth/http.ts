import { OAUTH_CORS_HEADERS } from "./utils";
import { OAuthError } from "./service";

/** JSON for OAuth endpoints: never cached, readable cross-origin (no cookies are involved). */
export function oauthJson(body: unknown, status = 200): Response {
	return Response.json(body, { status, headers: { ...OAUTH_CORS_HEADERS, "Cache-Control": "no-store", Pragma: "no-cache" } });
}

export function oauthErrorResponse(error: unknown): Response {
	if (error instanceof OAuthError) return oauthJson({ error: error.code, error_description: error.description }, error.status);
	console.error("OAuth request failed", error);
	return oauthJson({ error: "server_error", error_description: "The request could not be completed" }, 500);
}

export function oauthPreflight(): Response {
	return new Response(null, { status: 204, headers: OAUTH_CORS_HEADERS });
}

/** Token and revocation requests are form-encoded (RFC 6749 §4.1.3); JSON is accepted too. */
export async function readOAuthParams(request: Request): Promise<URLSearchParams> {
	const type = request.headers.get("Content-Type") ?? "";
	const text = await request.text();
	if (text.length > 16 * 1024) throw new OAuthError("invalid_request", "Request body too large");
	if (type.includes("application/json")) {
		const params = new URLSearchParams();
		try {
			const body = JSON.parse(text) as Record<string, unknown>;
			for (const [key, value] of Object.entries(body)) if (typeof value === "string") params.set(key, value);
		} catch {
			throw new OAuthError("invalid_request", "Malformed JSON body");
		}
		return params;
	}
	return new URLSearchParams(text);
}
