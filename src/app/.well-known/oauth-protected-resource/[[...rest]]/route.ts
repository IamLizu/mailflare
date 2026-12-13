import { getEnv } from "@/lib/cloudflare";
import { oauthOrigin } from "@/lib/oauth/service";
import { oauthJson, oauthPreflight } from "@/lib/oauth/http";
import { protectedResourceMetadata } from "@/lib/oauth/utils";

// RFC 9728 protected resource metadata for /mcp. Also answers /.well-known/oauth-protected-resource/mcp.
export function GET(request: Request) {
	return oauthJson(protectedResourceMetadata(oauthOrigin(getEnv(), request)));
}
export const OPTIONS = oauthPreflight;
export const dynamic = "force-dynamic";
