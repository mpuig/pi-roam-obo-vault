// Component test for VaultConnectionKind's view in a real browser (`componentPage`).
import assert from "node:assert/strict";
import { it } from "node:test";
import { componentPage } from "@earendil-works/pi-roam/v1/testing/component";
import { waitFor } from "@testing-library/dom";
import { VaultConnectionKind, VaultConnectionView } from "../contract.ts";

it("shows connection status and lets an Admin pause, resume, and revoke, while a Viewer sees read-only status", async () => {
	const page = await componentPage({ as: "admin" });
	const connection = await page.make(VaultConnectionKind, {
		name: "GitHub OAuth",
		input: {
			provider: "github",
			accountLabel: "octocat",
			allowedScopes: ["read:user"],
			allowedRepos: ["acme/app"],
		},
	});
	page.show(connection, VaultConnectionView);

	await page.screen.findByText(/Active/);
	await page.user.click(await page.screen.findByRole("button", { name: "Pause" }));
	await page.screen.findByText(/Paused/);
	await page.user.click(await page.screen.findByRole("button", { name: "Resume" }));
	await page.screen.findByText(/Active/);

	// Downgrading to Viewer removes management buttons while keeping read-only metadata visible.
	await page.setRole("viewer");
	await waitFor(() => assert.ok(page.screen.queryByRole("button", { name: "Pause" }) === null));
	await page.screen.findByText(/Active/);

	// Restoring Admin allows revoking the connection.
	await page.setRole("admin");
	await page.user.click(await page.screen.findByRole("button", { name: "Revoke" }));
	await page.screen.findByText(/Revoked/);
	await waitFor(() => assert.ok(page.screen.queryByRole("button", { name: "Revoke" }) === null));
});
