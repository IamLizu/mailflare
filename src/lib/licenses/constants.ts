import type { LicensePlan } from "./types";

export const LICENSE_PRODUCT_IDS: Record<Exclude<LicensePlan, "community">, string> = {
	pro: "ebafa58f-af9f-4b8a-a48d-6cfd44dd2053",
	team: "6e42b54c-3221-4f8f-93a7-bab494f9e224",
};

/**
 * LOCAL CHANGE (not upstream): every Pro and Team feature is on without a license key.
 * Read by `toLicenseStatus` (service.ts) and `isTeamMailboxSharingEnabled` (mailboxes/access-utils.ts).
 * Set to false to go back to upstream behaviour; reapply after an upstream merge if it conflicts.
 */
export const LICENSE_GATES_UNLOCKED = true;

export const LICENSE_STATUS_CHANGED_EVENT = "mailflare:license-status-changed";
