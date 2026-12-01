import { invoke } from "@tauri-apps/api/core";

export interface VpnConnection {
  id: string;
  client: "atrust" | "easy_connect" | "open_vpn_connect" | "clash" | "tailscale";
  label: string;
  gateway: string;
  program: string;
  account_ids: string[];
  default_account_id: string | null;
  ask_each_time: boolean;
}
export interface VpnPortal {
  id: string;
  name: string;
  target_kind: "url" | "app";
  target: string;
  connection_id: string;
  account_ids: string[];
  default_account_id: string | null;
  ask_each_time: boolean;
  auto_submit: boolean;
}
export interface VpnWorkbench {
  connections: VpnConnection[];
  portals: VpnPortal[];
}
export interface VpnDeskView {
  workbench: VpnWorkbench;
  accounts: { id: string; title: string; account: string | null; url: string | null; alive: boolean }[];
  clients: { client: VpnConnection["client"]; installed: boolean; path: string | null }[];
  windows: boolean;
  fill_mode: string;
  fill_note: string;
}
export interface VpnConnectResult {
  session_id: number;
  started: boolean;
  message: string;
}
export interface VpnRuntimeStatus {
  connection_id: string;
  state: "disconnected" | "connecting" | "connected" | "client_running" | "unknown" | "unavailable";
  message: string;
  can_disconnect: boolean;
  can_close: boolean;
}

export type EntryKind =
  | "website"
  | "api_token"
  | "ssh"
  | "mailbox"
  | "mail_auth"
  | "server"
  | "database"
  | "client_cert"
  | "vpn";

export interface EntryDto {
  id: string;
  kind: EntryKind;
  title: string;
  account: string | null;
  url: string | null;
  folder_id: string | null;
  tags: string[];
  pinned: boolean;
  expires_at: string | null;
  use_count: number;
  last_used_at: string | null;
  updated_at: string;
  has_totp: boolean;
  fingerprint: string | null;
}

export interface EntryField {
  label: string;
  value: string;
}

export interface EntryProfile {
  entry: EntryDto;
  notes: string | null;
  fields: EntryField[];
}

export type CredentialProfileAdapter = "http" | "github" | "zoomkey_jira" | "zoomkey_crm";

/** Request recipes only. Tokens, passwords and private keys stay in the vault entry. */
export interface CredentialProfileAuth {
  kind: "bearer" | "basic" | "header" | "mtls";
  header_name?: string | null;
  prefix?: string | null;
  client_cert_id?: string | null;
  ca_bundle_path?: string | null;
}

export interface CredentialOperation {
  name: string;
  description: string;
  method: string;
  path_template: string;
  params: Record<string, unknown>;
  query_params: string[];
  body_params: string[];
  fixed_query: Record<string, string>;
  fixed_body: Record<string, unknown>;
  risk: "low" | "medium" | "high";
  read_only: boolean;
}

export interface CredentialProfile {
  version: number;
  adapter: CredentialProfileAdapter;
  service: string;
  origin: string;
  auth: CredentialProfileAuth;
  allowed_methods: string[];
  allowed_path_prefixes: string[];
  operations: CredentialOperation[];
}

export interface CredentialProfileApi {
  get: (id: string) => Promise<CredentialProfile | null>;
  set: (id: string, profile: CredentialProfile | null) => Promise<CredentialProfile | null>;
  reset: (id: string) => Promise<CredentialProfile | null>;
}

export type WebsiteDuplicate = EntryDto;

export type SyncKind = "webdav" | "s3";

export interface SyncView {
  configured: boolean;
  kind: SyncKind | null;
  endpoint: string;
  username: string;
  bucket: string;
  region: string;
  prefix: string;
  has_secret: boolean;
  device_id: string;
  last_sync_at: string | null;
  last_result: string | null;
  auto_sync: boolean;
  auto_sync_secs: number;
  conditional_verified: boolean;
}

export interface SyncSaveInput {
  kind: SyncKind;
  endpoint: string;
  username: string;
  secret?: string | null;
  bucket?: string | null;
  region?: string | null;
  prefix?: string | null;
  auto_sync?: boolean;
  auto_sync_secs?: number;
}

export type SyncPhase = "preview" | "conflicts" | "committed" | "local_pending" | "blocked";
export type SyncConflictKind = "edit_edit" | "delete_edit";

export interface SyncConflictDetail {
  id: string;
  title: string;
  kind: SyncConflictKind;
  local_deleted: boolean;
  remote_deleted: boolean;
}

export interface SyncResolution {
  id: string;
  choice: "local" | "remote" | "both";
  confirm_delete_edit: boolean;
}

export interface SyncReport {
  pulled: number;
  pushed: number;
  unchanged: number;
  removed: number;
  conflicts: string[];
  remote_missing: boolean;
  phase: SyncPhase;
  blocked: string | null;
  retryable: boolean;
  conflict_details: SyncConflictDetail[];
}

export interface SyncPreview {
  token: string;
  expires_in_secs: number;
  report: SyncReport;
}

export interface SyncVerifyResult {
  verified: boolean;
  probe_cleaned: boolean;
  scope: string;
}

export interface ClientCertInfo {
  id: string;
  title: string;
  fingerprint: string | null;
  certificateCount: number | null;
  hasPassphrase: boolean;
}

export interface CsvImportSample {
  title: string;
  url: string;
  username: string;
  has_password: boolean;
  has_totp: boolean;
}

export interface CsvImportPreview {
  format: string;
  total: number;
  importable: number;
  skipped_existing: number;
  skipped_invalid: number;
  sample: CsvImportSample[];
}

export interface CsvImportResult {
  format: string;
  inserted: number;
  updated: number;
  skipped_existing: number;
  skipped_invalid: number;
}

export interface CsvPreview {
  token: string;
  summary: CsvImportPreview;
}

export interface BackupSummary {
  version: number;
  entries: number;
  trash: number;
  folders: number;
  tags: number;
  tombstones: number;
  includes_settings: boolean;
  warnings: string[];
}

export interface BackupPreview {
  token: string;
  summary: BackupSummary;
}

export interface BackupRestoreResult {
  imported: number;
  skipped: number;
}

export interface ImportClientCertInput {
  id?: string | null;
  title: string;
  certPath: string;
  keyPath: string;
  passphrase?: string | null;
  account?: string | null;
  url?: string | null;
  folderId?: string | null;
  tags: string[];
  pinned: boolean;
  expiresAt?: string | null;
  notes?: string | null;
}

export interface ListFilter {
  query?: string | null;
  kind?: EntryKind | null;
  kinds?: EntryKind[];
  folder_id?: string | null;
  uncategorized?: boolean;
  tag?: string | null;
  trash?: boolean;
  sort?: "use_count" | "updated" | "title";
}

export interface FolderDto {
  id: string;
  name: string;
}

export interface AuditEvent {
  id: string;
  at: string;
  action: string;
  entry_id: string | null;
  detail: string;
  operation: string;
  result: string;
  result_label: string;
  description: string;
}

export interface AuditQuery {
  keyword: string;
  actions: string[];
  result: string;
  from: string | null;
  to: string | null;
  limit: number;
  offset: number;
}

export interface AuditPage {
  items: AuditEvent[];
  total: number;
  actions: [string, string][];
  results: [string, string][];
}

export interface Counts {
  total: number;
  website: number;
  api_token: number;
  ssh: number;
  mailbox: number;
  mail_auth: number;
  server: number;
  database: number;
  client_cert: number;
  vpn: number;
  trash: number;
}

export interface Status {
  initialized: boolean;
  unlocked: boolean;
  counts: Counts | null;
}

export interface McpStatus {
  running: boolean;
  port: number;
  url: string;
  fill_url: string;
  has_token: boolean;
  has_fill_token: boolean;
  listen_mode: string;
  listen_address: string;
  /**
   * Set when the configured LAN listener could not bind and MCP is running
   * loopback-only. `null` means the listener bound as configured.
   */
  last_error: string | null;
}

export interface McpListen {
  mode: string;
  address: string;
}

export interface ExtensionInstallStatus {
  dest_path: string;
  bundled_version: string;
  installed: boolean;
  installed_version: string | null;
  outdated: boolean;
  chrome: { available: boolean };
  edge: { available: boolean };
}

export interface ZoomkeyEndpointPolicy {
  base_url: string;
  credential_id: string;
  client_cert_id: string;
  ca_bundle_path: string;
}

export interface ZoomkeyMcpPolicy {
  enabled: boolean;
  allowed_hosts: string[];
  jira: ZoomkeyEndpointPolicy;
  crm: ZoomkeyEndpointPolicy;
}

export interface ZoomkeyCredentialOption {
  id: string;
  title: string;
  account: string | null;
}

export interface ZoomkeyCertOption {
  id: string;
  title: string;
}

export interface ZoomkeyCandidates {
  jira_credentials: ZoomkeyCredentialOption[];
  crm_credentials: ZoomkeyCredentialOption[];
  client_certs: ZoomkeyCertOption[];
}

export interface MailAccount {
  id: string;
  title: string;
  email: string;
  provider: string;
  providerLabel: string;
  /** False when the provider has no IMAP preset and the entry carries no usable host. */
  supported: boolean;
}

export interface MailFolder {
  /** The server's own folder name; pass it back verbatim. */
  name: string;
  /** inbox / sent / drafts / archive / trash / other. */
  role: string;
  /** Chinese label for a standard role; empty for other. */
  display: string;
  /** Unread count from the local cache; 0 until a sync has counted the folder. */
  unread: number;
}

export type MailFilter = "all" | "unread" | "attached" | "flagged";

export interface MailMessage {
  uid: number;
  from: string;
  subject: string;
  date: string;
  hasAttachment: boolean;
  seen: boolean;
  flagged: boolean;
  /** Body snippet from the cache; only the local store fills it in. */
  preview?: string;
}

/** Per-role unread counts from the local cache; the sidebar badge only sums inbox + archive. */
export interface MailUnreadByRole {
  inbox: number;
  archive: number;
  sent: number;
  drafts: number;
  trash: number;
  other: number;
}

/**
 * `cached` marks a listing that came straight from the local store without a server
 * round trip (offline, or the cache was shown first while a refresh ran in the background).
 * `fetchedAt` is the cache's own last-update stamp, ISO-8601.
 */
export interface MailListResult {
  messages: MailMessage[];
  cached: boolean;
  fetchedAt: string | null;
}

/**
 * `mail_list` 现在直接返回一排消息；缓存状态由 mail-backend 补上 `{ messages, cached, fetchedAt }`
 * 之后再切换。这里两种形状都认，后端上线前后都不需要再动界面。
 */
export type MailListPayload = MailMessage[] | MailListResult;

export function normalizeMailList(payload: MailListPayload | null | undefined): MailListResult {
  if (Array.isArray(payload)) return { messages: payload, cached: false, fetchedAt: null };
  if (payload === null || typeof payload !== "object") return { messages: [], cached: false, fetchedAt: null };
  return {
    messages: Array.isArray(payload.messages) ? payload.messages : [],
    cached: payload.cached === true,
    fetchedAt: typeof payload.fetchedAt === "string" ? payload.fetchedAt : null,
  };
}

export interface MailSyncAccount {
  entryId: string;
  title: string;
  newCount: number;
  samples: string[];
  failed: boolean;
}

export interface MailSyncReport {
  accounts: MailSyncAccount[];
  unread: number;
}

export interface MailProbeReport {
  host: string;
  port: number;
  folders: MailFolder[];
  unread: number;
}

export interface MailDiscoveredServer {
  host: string;
  port: number;
  /** preset / autoconfig / guess. */
  source: string;
}

export interface MailSearchHit {
  folder: string;
  uid: number;
  from: string;
  subject: string;
  date: string;
  seen: boolean;
}

export interface MailBody {
  text: string;
  html: string | null;
  truncated: boolean;
}

export interface MailAttachment {
  part: string;
  filename: string;
  mime: string;
  size: number | null;
}

export interface McpToolInfo {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  readOnly: boolean;
  risk: string;
}

export type SecretPayload =
  | { type: "website"; url?: string | null; username?: string | null; password: string; totp_secret?: string | null }
  | { type: "api_token"; service: string; account?: string | null; token: string }
  | { type: "ssh"; key_type: string; private_key: string; passphrase?: string | null; public_fingerprint?: string | null }
  | {
      type: "mailbox";
      email: string;
      password: string;
      imap_host?: string | null;
      imap_port?: number | null;
      smtp_host?: string | null;
      smtp_port?: number | null;
    }
  | { type: "mail_auth"; email: string; provider: string; auth_code: string }
  | { type: "server"; host: string; port?: number | null; protocol: string; username: string; password: string }
  | {
      type: "database";
      engine: string;
      host: string;
      port?: number | null;
      database: string;
      username: string;
      password: string;
    }
  | { type: "client_cert"; cert_pem: string; key_pem: string; passphrase?: string | null }
  | { type: "vpn"; username?: string | null; password: string; login_url?: string | null };

export interface UpsertEntry {
  id?: string | null;
  kind: EntryKind;
  title: string;
  account?: string | null;
  url?: string | null;
  folder_id?: string | null;
  tags: string[];
  pinned: boolean;
  expires_at?: string | null;
  notes?: string | null;
  secret: SecretPayload;
}

export const api = {
  status: () => invoke<Status>("get_status"),
  vpnGet: () => invoke<VpnDeskView>("vpn_workbench_get"),
  vpnSave: (workbench: VpnWorkbench) => invoke<VpnWorkbench>("vpn_workbench_save", { workbench }),
  vpnConnect: (connectionId: string, accountId: string | null = null) =>
    invoke<VpnConnectResult>("vpn_connect", { connectionId, accountId }),
  vpnRuntimeStatus: () => invoke<VpnRuntimeStatus[]>("vpn_runtime_status"),
  vpnDisconnect: (connectionId: string) => invoke<void>("vpn_disconnect", { connectionId }),
  vpnCloseClient: (connectionId: string) => invoke<void>("vpn_close_client", { connectionId }),
  vpnCancel: (sessionId: number) => invoke("vpn_cancel", { sessionId }),
  vpnFinishOpen: (sessionId: number) => invoke("vpn_finish_open", { sessionId }),
  vpnPlan: (portalId: string, reachable: boolean, explicitSwitch: boolean) =>
    invoke<string>("vpn_plan", { portalId, reachable, explicitSwitch }),
  setup: (password: string) => invoke("setup_vault", { password }),
  unlock: (password: string) => invoke("unlock_vault", { password }),
  list: (filter: ListFilter) => invoke<EntryDto[]>("list_entries", { filter }),
  counts: (filter: ListFilter) => invoke<Counts>("list_counts", { filter }),
  findWebsiteDuplicates: (url: string, username: string, excludeId?: string | null) =>
    invoke<WebsiteDuplicate[]>("find_website_duplicates", { url, username, excludeId: excludeId ?? null }),
  create: (input: UpsertEntry, allowDuplicate = false) =>
    invoke<EntryDto>("create_entry", { input, allowDuplicate }),
  remove: (ids: string[]) => invoke<number>("delete_entries", { ids }),
  restore: (ids: string[]) => invoke<number>("restore_entries", { ids }),
  emptyTrash: () => invoke<number>("empty_trash"),
  pin: (id: string, pinned: boolean) => invoke("pin_entry", { id, pinned }),
  folders: () => invoke<FolderDto[]>("list_folders"),
  createFolder: (name: string) => invoke<FolderDto>("create_folder", { name }),
  renameFolder: (id: string, name: string) => invoke<FolderDto>("rename_folder", { id, name }),
  deleteFolder: (id: string) => invoke<number>("delete_folder", { id }),
  mergeFolders: (sourceId: string, targetId: string) =>
    invoke<number>("merge_folders", { sourceId, targetId }),
  tags: () => invoke<string[]>("list_tags"),
  renameTag: (oldName: string, newName: string) => invoke<void>("rename_tag", { oldName, newName }),
  deleteTag: (name: string) => invoke<number>("delete_tag", { name }),
  mergeTags: (sourceName: string, targetName: string) =>
    invoke<number>("merge_tags", { sourceName, targetName }),
  audit: (query: AuditQuery) => invoke<AuditPage>("list_audit", { query }),
  copy: (id: string, field: string) => invoke("copy_secret", { id, field }),
  copyClientCert: (id: string) => invoke("copy_client_cert", { id }),
  reveal: (id: string) => invoke<SecretPayload>("reveal_secret", { id }),
  clientCertInfo: (id: string) => invoke<ClientCertInfo>("client_cert_info", { id }),
  updateClientCertMetadata: (input: {
    id: string;
    title: string;
    account?: string | null;
    url?: string | null;
    folderId?: string | null;
    tags: string[];
    pinned: boolean;
    expiresAt?: string | null;
    notes?: string | null;
  }) => invoke<EntryDto>("update_client_cert_metadata", { input }),
  importClientCert: (input: ImportClientCertInput) => invoke<EntryDto>("import_client_cert", { input }),
  notes: (id: string) => invoke<string | null>("get_notes", { id }),
  profile: (id: string) => invoke<EntryProfile>("entry_profile", { id }),
  credentialProfileGet: (id: string) => invoke<CredentialProfile | null>("credential_profile_get", { id }),
  credentialProfileSet: (id: string, profile: CredentialProfile | null) =>
    invoke<CredentialProfile | null>("credential_profile_set", { id, profile }),
  credentialProfileReset: (id: string) => invoke<CredentialProfile | null>("credential_profile_reset", { id }),
  genPassword: (opts: {
    mode?: "password" | "passphrase";
    length?: number;
    upper?: boolean;
    lower?: boolean;
    digits?: boolean;
    symbols?: boolean;
    ensureEach?: boolean;
    wordCount?: number;
    separator?: string;
  }) => invoke<string>("gen_password", { opts }),
  backupInspect: (args: { path: string; backupPassword: string }) =>
    invoke<BackupPreview>("backup_inspect", args),
  backupRestore: (args: { token: string; overwrite: boolean; restoreSettings: boolean }) =>
    invoke<BackupRestoreResult>("backup_restore", args),
  backupRestoreNew: (args: { token: string; newPassword: string; restoreSettings: boolean }) =>
    invoke<BackupRestoreResult>("backup_restore_new", args),
  backupExport: (args: { path: string; password: string; includeSettings: boolean }) =>
    invoke<void>("backup_export", args),
  csvPreview: (args: { path: string }) => invoke<CsvPreview>("csv_preview", args),
  csvCommit: (args: { token: string; password: string; riskConfirmed: boolean; overwrite: boolean }) =>
    invoke<CsvImportResult>("csv_commit", args),
  csvExport: (args: { path: string; password: string; riskConfirmed: boolean }) =>
    invoke<void>("csv_export", args),
  settingsGet: () =>
    invoke<{ clipboard_secs: number; hotkey: string; mail_auto_sync_secs: number }>("settings_get"),
  settingsSet: (settings: { clipboard_secs: number; hotkey: string; mail_auto_sync_secs: number }) =>
    invoke("settings_set", { settings }),
  syncStatus: () => invoke<SyncView>("sync_status"),
  syncSave: (input: SyncSaveInput) => invoke<SyncView>("sync_save", { input }),
  syncClear: () => invoke("sync_clear"),
  syncPreview: () => invoke<SyncPreview>("sync_preview"),
  syncCommit: (args: {
    token: string;
    resolutions: { id: string; choice: string; confirm_delete_edit: boolean }[];
  }) => invoke<SyncReport>("sync_commit", args),
  syncVerifyConditional: () => invoke<SyncVerifyResult>("sync_verify_conditional"),
  changeMaster: (oldPassword: string, newPassword: string) =>
    invoke("change_master", { oldPassword, newPassword }),
  window: (action: string) => invoke("window_control", { action }),
  home: () =>
    invoke<{ counts: Counts; recent: EntryDto[]; expiring: EntryDto[] }>("home_overview"),
  mcpStatus: () => invoke<McpStatus>("mcp_status"),
  mcpListenGet: () => invoke<McpListen>("mcp_listen_get"),
  mcpListenSet: (input: McpListen) => invoke<McpStatus>("mcp_listen_set", { input }),
  mcpRotate: () => invoke<McpStatus>("mcp_rotate_token"),
  fillRotate: () => invoke<McpStatus>("fill_rotate_token"),
  revealMcpToken: () => invoke<string>("reveal_mcp_token"),
  revealFillToken: () => invoke<string>("reveal_fill_token"),
  copyMcpToken: () => invoke("copy_mcp_token"),
  copyFillToken: () => invoke("copy_fill_token"),
  copyMcpSnippet: () => invoke("copy_mcp_snippet"),
  fillOpenPairing: () =>
    invoke<{ active: boolean; code: string | null; expires_in_secs: number; port: number }>("fill_open_pairing"),
  fillPairingStatus: () =>
    invoke<{ active: boolean; code: string | null; expires_in_secs: number; port: number }>("fill_pairing_status"),
  copyPairingCode: () => invoke("copy_pairing_code"),
  extensionInstallStatus: () => invoke<ExtensionInstallStatus>("extension_install_status"),
  extensionInstall: () => invoke<ExtensionInstallStatus>("extension_install"),
  extensionOpenFolder: () => invoke("extension_open_folder"),
  copyExtensionPath: () => invoke("copy_extension_path"),
  extensionOpenBrowser: (browser: "chrome" | "edge") =>
    invoke<string>("extension_open_browser", { browser }),
  mcpTools: () => invoke<McpToolInfo[]>("mcp_tools"),
  zoomkeyPolicyGet: () => invoke<ZoomkeyMcpPolicy>("zoomkey_policy_get"),
  zoomkeyPolicySet: (policy: ZoomkeyMcpPolicy) => invoke<ZoomkeyMcpPolicy>("zoomkey_policy_set", { policy }),
  zoomkeyCandidates: () => invoke<ZoomkeyCandidates>("zoomkey_candidates"),
  zoomkeyTest: (endpoint: "jira" | "crm") => invoke<string>("zoomkey_test_connection", { endpoint }),
  mailAccounts: () => invoke<MailAccount[]>("mail_accounts"),
  mailFolders: (entryId: string, refresh = false) =>
    invoke<MailFolder[]>("mail_folders", { request: { entryId, refresh } }),
  /**
   * Cache-first listing: the command may answer from the local store instantly and
   * refresh in the background, so callers must tolerate `messages` arriving twice.
   */
  mailList: (entryId: string, folder: string, options: { beforeUid?: number; filter?: MailFilter; keyword?: string; cacheOnly?: boolean } = {}) =>
    invoke<MailListPayload>("mail_list", {
      request: {
        entryId,
        folder,
        beforeUid: options.beforeUid ?? null,
        filter: options.filter ?? "all",
        keyword: options.keyword ?? "",
        cacheOnly: options.cacheOnly ?? false,
      },
    }),
  /** `markSeen` records the read state locally only; the server is never written. */
  mailBody: (entryId: string, uid: number, folder: string, options: { markSeen?: boolean } = {}) =>
    invoke<MailBody>("mail_body", { request: { entryId, uid, folder, markSeen: options.markSeen === true } }),
  /** Queues body prefetch; resolves to 1 if queued, 0 if a pass already runs. */
  mailPrefetch: (entryId: string, folder: string, limit = 5) =>
    invoke<number>("mail_prefetch", { request: { entryId, folder, limit } }),
  /** Explicit user actions write the server first; failed writes leave the cache unchanged. */
  mailSetSeen: (entryId: string, uid: number, seen: boolean, folder: string) =>
    invoke<void>("mail_set_seen", { request: { entryId, uid, folder, seen } }),
  mailDelete: (entryId: string, uid: number, folder: string) =>
    invoke<void>("mail_delete", { request: { entryId, uid, folder } }),
  mailUnreadByRole: () => invoke<MailUnreadByRole>("mail_unread_by_role"),
  mailAttachments: (entryId: string, uid: number, folder: string) =>
    invoke<MailAttachment[]>("mail_attachments", { request: { entryId, uid, folder } }),
  mailSaveAttachment: (entryId: string, uid: number, part: string, path: string, folder: string) =>
    invoke<number>("mail_save_attachment", { request: { entryId, uid, part, path, folder } }),
  mailDiscover: (email: string) => invoke<MailDiscoveredServer>("mail_discover", { request: { email } }),
  mailTest: (request: {
    entryId?: string | null;
    email?: string;
    secret?: string;
    imapHost?: string | null;
    imapPort?: number | null;
  }) => invoke<MailProbeReport>("mail_test", { request }),
  mailSync: () => invoke<MailSyncReport>("mail_sync"),
  mailUnreadCount: () => invoke<number>("mail_unread_count"),
  mailSearch: (entryId: string, keyword: string) =>
    invoke<MailSearchHit[]>("mail_search", { request: { entryId, keyword } }),
};
