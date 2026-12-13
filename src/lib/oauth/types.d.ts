export type OAuthClient = {
	id: string;
	name: string;
	redirectUris: string[];
	clientUri: string | null;
};

export type OAuthTokenResponse = {
	access_token: string;
	token_type: "Bearer";
	expires_in: number;
	refresh_token: string;
	scope: string;
};
