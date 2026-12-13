import assert from "node:assert/strict";
import test from "node:test";
import {
	authorizationServerMetadata,
	base64UrlEncode,
	isAcceptedResource,
	isMetadataClientId,
	isValidCodeChallenge,
	matchRedirectUri,
	mcpChallengeHeader,
	parseScopeParam,
	protectedResourceMetadata,
	safeOAuthReturnPath,
	scopesNeedMailbox,
	validateRedirectUri,
	verifyPkce,
	withRedirectParams,
} from "../src/lib/oauth/utils.ts";

const origin = "https://mail.example.com";

test("PKCE S256 matches the RFC 7636 appendix B example", async () => {
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
	const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
	assert.equal(isValidCodeChallenge(challenge), true);
	assert.equal(await verifyPkce(verifier, challenge), true);
	assert.equal(await verifyPkce(`${verifier.slice(0, -1)}h`, challenge), false);
	assert.equal(await verifyPkce("short", challenge), false);
	assert.equal(await verifyPkce(null, challenge), false);
});

test("challenges must be 43 base64url characters", () => {
	assert.equal(isValidCodeChallenge("plain-text"), false);
	assert.equal(isValidCodeChallenge(`${"a".repeat(42)}=`), false);
	assert.equal(isValidCodeChallenge(null), false);
	assert.equal(base64UrlEncode(new Uint8Array([251, 255])), "-_8");
});

test("registered redirect URIs: https, loopback http and app schemes only", () => {
	assert.equal(validateRedirectUri("https://claude.ai/api/mcp/auth_callback"), "https://claude.ai/api/mcp/auth_callback");
	assert.equal(validateRedirectUri("http://127.0.0.1:33418/callback"), "http://127.0.0.1:33418/callback");
	assert.equal(validateRedirectUri("http://localhost/cb"), "http://localhost/cb");
	assert.equal(validateRedirectUri("cursor://anysphere.cursor-mcp/oauth/callback"), "cursor://anysphere.cursor-mcp/oauth/callback");
	for (const bad of ["http://evil.example/cb", "javascript:alert(1)", "data:text/html,x", "https://a.example/cb#frag", "https://user:pw@a.example/cb", "file:///etc/passwd", "", 42, "not a url"]) {
		assert.equal(validateRedirectUri(bad), null, String(bad));
	}
});

test("redirect matching is exact, except for the port of a loopback URI", () => {
	const registered = ["https://claude.ai/api/mcp/auth_callback", "http://127.0.0.1:1000/cb"];
	assert.equal(matchRedirectUri("https://claude.ai/api/mcp/auth_callback", registered), "https://claude.ai/api/mcp/auth_callback");
	assert.equal(matchRedirectUri("https://claude.ai/api/mcp/auth_callback?x=1", registered), null);
	assert.equal(matchRedirectUri("http://127.0.0.1:5555/cb", registered), "http://127.0.0.1:5555/cb");
	assert.equal(matchRedirectUri("http://127.0.0.1:5555/other", registered), null);
	assert.equal(matchRedirectUri("http://localhost:5555/cb", registered), null);
	assert.equal(matchRedirectUri(null, registered), null);
	assert.equal(matchRedirectUri(null, ["https://one.example/cb"]), "https://one.example/cb");
});

test("redirect parameters keep the client's own query", () => {
	assert.equal(withRedirectParams("https://a.example/cb?x=1", { code: "c", state: "s t", skipped: undefined }), "https://a.example/cb?x=1&code=c&state=s+t");
});

test("scopes: unknown ones are dropped and calendar-only needs no mailbox", () => {
	assert.deepEqual(parseScopeParam("mcp:draft openid mcp:read  mcp:admin"), ["mcp:read", "mcp:draft"]);
	assert.deepEqual(parseScopeParam(null), []);
	assert.equal(scopesNeedMailbox(["mcp:calendar-read"]), false);
	assert.equal(scopesNeedMailbox(["mcp:calendar-read", "mcp:read"]), true);
});

test("the login return path can only be the authorize screen", () => {
	assert.equal(safeOAuthReturnPath("/oauth/authorize?client_id=x"), "/oauth/authorize?client_id=x");
	for (const bad of ["https://evil.example/oauth/authorize?x", "//evil.example/oauth/authorize?x", "/inbox", "/oauth/authorize", "/oauth/authorize?\\evil", null, undefined]) {
		assert.equal(safeOAuthReturnPath(bad), null, String(bad));
	}
});

test("resource indicators must name this server's MCP endpoint", () => {
	assert.equal(isAcceptedResource(null, origin), true);
	assert.equal(isAcceptedResource(`${origin}/mcp`, origin), true);
	assert.equal(isAcceptedResource(origin, origin), true);
	assert.equal(isAcceptedResource("https://other.example/mcp", origin), false);
});

test("metadata-document client IDs are https URLs with a path", () => {
	assert.equal(isMetadataClientId("https://app.example/oauth/client.json"), true);
	assert.equal(isMetadataClientId("https://app.example/"), false);
	assert.equal(isMetadataClientId("oac_123"), false);
	assert.equal(isMetadataClientId(`https://app.example/${"a".repeat(200)}`), false);
});

test("discovery documents point at each other and at /mcp", () => {
	const resource = protectedResourceMetadata(origin);
	assert.equal(resource.resource, `${origin}/mcp`);
	assert.deepEqual(resource.authorization_servers, [origin]);
	const server = authorizationServerMetadata(origin);
	assert.equal(server.issuer, origin);
	assert.deepEqual(server.code_challenge_methods_supported, ["S256"]);
	assert.deepEqual(server.token_endpoint_auth_methods_supported, ["none"]);
	assert.equal(mcpChallengeHeader(origin), `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"`);
});
