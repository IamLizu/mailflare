"use client";

import { useState } from "react";
import { AlertTriangle, ShieldCheck } from "@/components/icons";
import { useLanguage } from "@/components/language-provider";
import { AuthShell } from "@/components/auth/auth-shell";
import { StepUpDialog } from "@/components/settings/step-up-dialog";
import { useSecurityStatus } from "@/components/settings/security-status-store";
import { MCP_KEY_SCOPES } from "@/components/settings/api-keys-settings-utils";
import { Alert, Button, Checkbox, InfoRow } from "@/design-system";
import { scopesNeedMailbox, type McpOAuthScope } from "@/lib/oauth/utils";
import { submitConsent, type AuthorizeRequest } from "./utils";

export function OAuthRequestError({ message }: { message: string }) {
	const { t } = useLanguage();
	return (
		<AuthShell icon={AlertTriangle} title={t("oauth.errorTitle")}>
			<Alert tone="danger" role="alert">{message}</Alert>
		</AuthShell>
	);
}

export function OAuthConsent({
	request,
	clientName,
	redirectHost,
	email,
	mailboxes,
	initialScopes,
}: {
	request: AuthorizeRequest;
	clientName: string;
	redirectHost: string;
	email: string;
	mailboxes: { id: string; address: string }[];
	initialScopes: McpOAuthScope[];
}) {
	const { t } = useLanguage();
	const { status } = useSecurityStatus();
	const [scopes, setScopes] = useState<McpOAuthScope[]>(initialScopes);
	const [mailboxIds, setMailboxIds] = useState<string[]>(mailboxes.length === 1 ? [mailboxes[0]!.id] : []);
	const [busy, setBusy] = useState(false);
	const [confirming, setConfirming] = useState(false);
	const [error, setError] = useState<string | null>(null);

	const needsMailbox = scopesNeedMailbox(scopes);
	const canAllow = scopes.length > 0 && (!needsMailbox || mailboxIds.length > 0);

	async function decide(decision: "allow" | "deny", stepUpToken?: string) {
		setBusy(true);
		setError(null);
		const result = await submitConsent({ ...request, decision, scopes, mailboxIds: needsMailbox ? mailboxIds : [], stepUpToken });
		if (result.redirect) {
			// A full navigation: the redirect may be another site or an app scheme such as cursor://.
			window.location.assign(result.redirect);
			return;
		}
		setBusy(false);
		if (result.code === "verification_required" && decision === "allow") {
			setConfirming(true);
			return;
		}
		setError(result.error ?? "Unable to complete the request");
	}

	function toggle<T extends string>(list: T[], value: T, on: boolean): T[] {
		return on ? [...new Set([...list, value])] : list.filter((item) => item !== value);
	}

	return (
		<AuthShell icon={ShieldCheck} title={t("oauth.title", { client: clientName })} description={t("oauth.description", { client: clientName, email })}>
			<div className="space-y-5">
				<Alert tone="warning">{t("oauth.redirectNotice", { host: redirectHost })}</Alert>

				<fieldset className="space-y-2">
					<legend className="mb-2 text-sm font-medium">{t("oauth.permissions")}</legend>
					{MCP_KEY_SCOPES.map((scope) => (
						<InfoRow key={scope.value} asChild>
							<label>
								<Checkbox checked={scopes.includes(scope.value)} disabled={busy} onChange={(event) => setScopes((current) => toggle(current, scope.value, event.target.checked))} />
								<span className="text-sm">
									<strong className="block">{t(scope.labelKey)}</strong>
									<span className="text-fg-muted">{t(scope.descriptionKey)}</span>
								</span>
							</label>
						</InfoRow>
					))}
				</fieldset>

				{needsMailbox && (
					<fieldset className="space-y-2">
						<legend className="mb-2 text-sm font-medium">{t("oauth.mailboxes")}</legend>
						{mailboxes.length === 0 && <p className="text-sm text-fg-muted">{t("apiKeys.noMailboxes")}</p>}
						{mailboxes.map((mailbox) => (
							<label key={mailbox.id} className="flex items-center gap-3 text-sm">
								<Checkbox checked={mailboxIds.includes(mailbox.id)} disabled={busy} onChange={(event) => setMailboxIds((current) => toggle(current, mailbox.id, event.target.checked))} />
								{mailbox.address}
							</label>
						))}
						{mailboxIds.length === 0 && mailboxes.length > 0 && <p className="text-xs text-fg-muted">{t("oauth.mailboxRequired")}</p>}
					</fieldset>
				)}

				{error && <Alert tone="danger" role="alert">{error}</Alert>}

				<div className="flex gap-2">
					<Button type="button" className="flex-1" disabled={busy || !canAllow} onClick={() => void decide("allow")}>{t("oauth.allow")}</Button>
					<Button type="button" variant="outline" disabled={busy} onClick={() => void decide("deny")}>{t("oauth.deny")}</Button>
				</div>
				<p className="text-xs text-fg-muted">{t("oauth.revokeHint")}</p>
			</div>

			<StepUpDialog
				open={confirming}
				hasPassword={status?.passwordSet ?? false}
				hasPasskey={(status?.passkeys.length ?? 0) > 0}
				requireSecondFactor={status?.requireSecondFactor ?? false}
				totpEnabled={status?.totpEnabled ?? false}
				action="api_key.create"
				description={t("oauth.stepUpDescription", { client: clientName })}
				onOpenChange={setConfirming}
				onAuthorized={(token) => { setConfirming(false); void decide("allow", token); }}
			/>
		</AuthShell>
	);
}
