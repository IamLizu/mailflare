import { getEnv } from "@/lib/cloudflare";
import { oauthOrigin } from "@/lib/oauth/service";
import { oauthJson, oauthPreflight } from "@/lib/oauth/http";
import { authorizationServerMetadata } from "@/lib/oauth/utils";

// RFC 8414 authorization server metadata for MCP sign-in.
export function GET(request: Request) {
	return oauthJson(authorizationServerMetadata(oauthOrigin(getEnv(), request)));
}
export const OPTIONS = oauthPreflight;
export const dynamic = "force-dynamic";
