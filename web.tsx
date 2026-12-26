// The obo.vault web facet: registers the VaultConnectionKind configuration view + settings and
// VaultPermissionRequest for Pi Roam's native Inbox.
import { Button, Input, Stack, Text, TextArea } from "@earendil-works/elanor-react";
import { defineFacet, Translations } from "@earendil-works/pi-roam/v1";
import {
	CheckRow,
	ErrorLine,
	KeyIcon,
	requestForm,
	type ThingSettingsProps,
	type ThingViewProps,
	thingPage,
	useAction,
	useMessages,
} from "@earendil-works/pi-roam/v1/web";
import { switchesPage } from "@earendil-works/pi-roam/v1/web/harness";
import { useState } from "react";
import {
	VAULT_SWITCHES,
	VaultConnectionKind,
	VaultConnectionView,
	VaultPermissionRequest,
	VaultToolsKind,
} from "./contract.ts";
import { messages } from "./messages.ts";

const READ_FIELDS = [
	"connectionId",
	"provider",
	"accountLabel",
	"status",
	"allowedScopes",
	"allowedRepos",
	"allowDraftOnly",
	"hasCredential",
] as const;

export default defineFacet((_host, self) => {
	thingPage(self, VaultConnectionKind, {
		title: messages.message("kindTitle"),
		icon: KeyIcon,
		configuration: true,
		views: [
			{
				id: VaultConnectionView,
				title: messages.message("view"),
				area: "main",
				component: VaultConnectionScreen,
				read: READ_FIELDS,
			},
		],
		settings: {
			component: VaultConnectionSettings,
			read: READ_FIELDS,
		},
	});
	requestForm(self, VaultPermissionRequest);
	switchesPage(self, VaultToolsKind, {
		title: messages.message("toolsTitle"),
		icon: KeyIcon,
		makeRow: CheckRow,
		note: messages.message("toolsNote"),
		hiddenLine: messages.message("toolsHidden"),
		switches: VAULT_SWITCHES,
		labels: {
			list_connections: { label: messages.message("toolListConnections") },
			propose_permission: { label: messages.message("toolProposePermission") },
		},
	});
	self.contribute(Translations, messages.translations);
});

function statusText(
	status: "active" | "paused" | "revoked",
	t: (key: "statusActive" | "statusPaused" | "statusRevoked") => string,
) {
	if (status === "active") return t("statusActive");
	if (status === "paused") return t("statusPaused");
	return t("statusRevoked");
}

function VaultConnectionScreen({ held }: ThingViewProps<typeof VaultConnectionKind, typeof READ_FIELDS>) {
	const { connectionId, provider, accountLabel, status, allowedScopes, allowedRepos, allowDraftOnly, hasCredential } =
		held.data;
	const edit = held.can.edit;
	const action = useAction(held);
	const { t } = useMessages(messages);

	return (
		<Stack gap="small">
			<Text data-vault-status={status}>
				{t("statusLabel")}: {statusText(status, t)}
			</Text>
			<Text data-vault-has-credential={String(hasCredential)}>
				{t("credentialLabel")}: {hasCredential ? t("credentialStored") : t("credentialMissing")}
			</Text>
			<Text data-vault-provider={provider}>
				{t("providerLabel")}: {provider}
			</Text>
			{accountLabel.length > 0 && (
				<Text data-vault-account={accountLabel}>
					{t("accountLabel")}: {accountLabel}
				</Text>
			)}
			<Text data-vault-id={connectionId}>
				{t("connectionIdLabel")}: {connectionId}
			</Text>
			<Text data-vault-scopes={allowedScopes.join(",")}>
				{t("scopesLabel")}: {allowedScopes.length > 0 ? allowedScopes.join(", ") : t("none")}
			</Text>
			<Text data-vault-repos={allowedRepos.join(",")}>
				{t("reposLabel")}: {allowedRepos.length > 0 ? allowedRepos.join(", ") : t("none")}
			</Text>
			{provider === "google" && (
				<Text data-vault-draft-only={String(allowDraftOnly)}>
					{t("draftOnlyLabel")}: {allowDraftOnly ? "true" : "false"}
				</Text>
			)}
			{edit !== undefined && status !== "revoked" && (
				<Stack gap="xSmall">
					{status === "active" ? (
						<Button
							data-vault-pause
							pending={action.pending}
							onClick={() => action.run((ctx) => edit.pause(ctx))}
						>
							{t("pause")}
						</Button>
					) : (
						<Button
							data-vault-resume
							pending={action.pending}
							onClick={() => action.run((ctx) => edit.resume(ctx))}
						>
							{t("resume")}
						</Button>
					)}
					<Button data-vault-revoke pending={action.pending} onClick={() => action.run((ctx) => edit.revoke(ctx))}>
						{t("revoke")}
					</Button>
				</Stack>
			)}
			<ErrorLine text={action.error} />
		</Stack>
	);
}

function VaultConnectionSettings({
	held,
	readOnly,
}: ThingSettingsProps<typeof VaultConnectionKind, typeof READ_FIELDS>) {
	const { provider, status, allowedRepos, hasCredential } = held.data;
	const edit = readOnly ? undefined : held.can.edit;
	const action = useAction(held);
	const { t } = useMessages(messages);
	const [reposDraft, setReposDraft] = useState<string>();
	const [accessTokenDraft, setAccessTokenDraft] = useState("");
	const [refreshTokenDraft, setRefreshTokenDraft] = useState("");
	const shownRepos = reposDraft ?? allowedRepos.join("\n");

	const saveRepos = async () => {
		if (edit === undefined || reposDraft === undefined) return;
		const sent = reposDraft;
		const parsed = sent
			.split("\n")
			.map((line) => line.trim())
			.filter((line) => line.length > 0);
		const result = await action.run((ctx) => edit.updatePolicy({ allowedRepos: parsed }, ctx));
		if (result.kind === "done") setReposDraft((now) => (now === sent ? undefined : now));
	};

	const saveCredential = async () => {
		if (edit === undefined) return;
		const accessToken = accessTokenDraft.trim();
		const refreshToken = refreshTokenDraft.trim();
		if (accessToken.length === 0) return;
		setAccessTokenDraft("");
		setRefreshTokenDraft("");
		await action.run((ctx) =>
			edit.setCredential(
				{
					accessToken,
					...(refreshToken.length > 0 ? { refreshToken } : {}),
				},
				ctx,
			),
		);
	};

	return (
		<Stack gap="small">
			<Text data-vault-settings-status={status}>
				{t("statusLabel")}: {statusText(status, t)}
			</Text>
			<Text data-vault-settings-credential={String(hasCredential)}>
				{t("credentialLabel")}: {hasCredential ? t("credentialStored") : t("credentialMissing")}
			</Text>
			{edit !== undefined && status !== "revoked" && (
				<Stack gap="xSmall">
					<Input
						data-vault-access-token-input
						type="password"
						autoComplete="off"
						aria-label={t("accessTokenLabel")}
						placeholder={t("accessTokenPlaceholder")}
						value={accessTokenDraft}
						onChange={(event) => setAccessTokenDraft(event.currentTarget.value)}
					/>
					<Input
						data-vault-refresh-token-input
						type="password"
						autoComplete="off"
						aria-label={t("refreshTokenLabel")}
						placeholder={t("refreshTokenPlaceholder")}
						value={refreshTokenDraft}
						onChange={(event) => setRefreshTokenDraft(event.currentTarget.value)}
					/>
					<Button
						data-vault-save-credential
						disabled={accessTokenDraft.trim().length === 0}
						pending={action.pending}
						onClick={saveCredential}
					>
						{t("saveCredential")}
					</Button>
				</Stack>
			)}
			{provider === "github" && (
				<Stack gap="xSmall">
					<Text>{t("reposHelp")}</Text>
					{edit !== undefined && status !== "revoked" ? (
						<>
							<TextArea
								data-vault-repos-input
								aria-label={t("reposLabel")}
								value={shownRepos}
								rows={5}
								onChange={(event) => setReposDraft(event.currentTarget.value)}
							/>
							<Button
								data-vault-save-policy
								disabled={reposDraft === undefined}
								pending={action.pending}
								onClick={saveRepos}
							>
								{t("savePolicy")}
							</Button>
						</>
					) : (
						<Text data-vault-repos={allowedRepos.join(",")}>
							{allowedRepos.length > 0 ? allowedRepos.join(", ") : t("none")}
						</Text>
					)}
				</Stack>
			)}
			{edit !== undefined && status !== "revoked" && (
				<Stack gap="xSmall">
					{status === "active" ? (
						<Button
							data-vault-pause
							pending={action.pending}
							onClick={() => action.run((ctx) => edit.pause(ctx))}
						>
							{t("pause")}
						</Button>
					) : (
						<Button
							data-vault-resume
							pending={action.pending}
							onClick={() => action.run((ctx) => edit.resume(ctx))}
						>
							{t("resume")}
						</Button>
					)}
					<Button data-vault-revoke pending={action.pending} onClick={() => action.run((ctx) => edit.revoke(ctx))}>
						{t("revoke")}
					</Button>
				</Stack>
			)}
			<ErrorLine text={action.error} />
		</Stack>
	);
}
