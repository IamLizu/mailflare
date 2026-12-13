import type { McpOAuthScope } from "@/lib/oauth/utils";

/** The authorization request, carried from the page to the consent API unchanged. */
export type AuthorizeRequest = {
	clientId: string;
	redirectUri: string;
	state: string | null;
	codeChallenge: string;
	resource: string | null;
};

export type ConsentDecision = AuthorizeRequest & {
	decision: "allow" | "deny";
	scopes: McpOAuthScope[];
	mailboxIds: string[];
	stepUpToken?: string;
};

export async function submitConsent(body: ConsentDecision): Promise<{ redirect?: string; error?: string; code?: string }> {
	const response = await fetch("/api/oauth/authorize", {
		method: "POST",
		credentials: "same-origin",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify(body),
	});
	const data = (await response.json().catch(() => ({}))) as { redirect?: string; error?: string; code?: string };
	if (!response.ok && !data.error) data.error = "Unable to complete the request";
	return data;
}
