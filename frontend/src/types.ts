export type User = {
  id: string;
  name: string;
  email: string;
  groups: string[];
  localGroups: string[];
  rights: string[];
  directRights?: string[];
  isAdmin: boolean;
  // False for Microsoft-backed accounts: no workspace password exists, so
  // "change password" is hidden; their vault doors live in vault settings.
  hasLocalPassword?: boolean;
};

export type BrowserExtensionClient = "chromium" | "firefox" | "safari" | "unknown";

export type BrowserExtensionConnectState = {
  user: User;
  phase: "connecting" | "connected" | "unavailable";
  error?: string;
};

export type NotificationPolicyModalState =
  | { mode: "closed" }
  | {
      mode: "resource";
      resource: Resource;
      useResourceOverride: boolean;
      draft: ExpiryNotificationPolicy;
      credentialDrafts: AppRegistrationCredentialPolicyInput[];
    };

export type NotificationAdminForm = {
  appRegistrationNotificationPolicy: ExpiryNotificationPolicy;
  keyVaultNotificationPolicy: ExpiryNotificationPolicy;
  notificationEmailEnabled: boolean;
  notificationEmailHost: string;
  notificationEmailPort: number;
  notificationEmailUsername: string;
  notificationEmailPassword: string;
  notificationEmailFrom: string;
  shareNotificationsEnabled: boolean;
  appRegistrationAutoSyncEnabled: boolean;
  appRegistrationSyncIntervalMinutes: number;
};

export type AdminForm = {
  entraTenantId: string;
  entraClientId: string;
  entraAuthority: string;
  entraRedirectUri: string;
  entraGroupSource: string;
  entraClientSecret: string;
  entraEnabled: boolean;
  azureReaderUseAmbientIdentity: boolean;
  keyVaultSources: KeyVaultSource[];
  rdpSigningEnabled: boolean;
};

export type UserSummary = {
  id: string;
  name: string;
  email: string;
  isAdmin: boolean;
  blocked: boolean;
  localGroups: string[];
  externalGroupCount: number;
  rightsCount: number;
};

export type ResolvedLocalGroup = {
  name: string;
  assignmentSource: string;
  matchedExternalGroup?: string;
  rights: string[];
};

export type UserAccessDetail = {
  id: string;
  name: string;
  email: string;
  // Local sign-in name; absent for Microsoft-backed accounts.
  username?: string;
  isAdmin: boolean;
  blocked: boolean;
  externalGroups: string[];
  resolvedLocalGroups: ResolvedLocalGroup[];
  directAssignedLocalGroups: string[];
  directRights: string[];
  rights: string[];
  capabilities: WorkspaceCapabilities;
};

export type UserAccessUpdateInput = {
  blocked: boolean;
  directLocalGroups: string[];
  directRights: string[];
};

export type CreateUserInput = {
  username: string;
  displayName: string;
  email: string;
  password: string;
  invite: boolean;
  isAdmin: boolean;
  blocked: boolean;
  directLocalGroups: string[];
};

export type VaultPasskeyDescriptor = {
  credentialId: string;
  prfSalt: string;
};

export type VaultMethodDetail = {
  method: string;
  label: string;
  nickname: string;
  createdAt: string;
};

export type VaultStatus = {
  hasVault: boolean;
  unlocked: boolean;
  methods: string[];
  passkeys: VaultPasskeyDescriptor[];
  methodDetails: VaultMethodDetail[];
};

// One live session as returned by GET /auth/sessions. `client` is a short
// label the server derives from the user agent ("Edge on Windows").
export type SessionInfo = {
  id: string;
  kind: "web" | "extension";
  createdAt: string;
  lastUsedAt: string;
  expiresAt: string;
  ip: string;
  client: string;
  current: boolean;
  vaultUnlocked: boolean;
};

// Generator page: server-made self-signed certificate (the browser cannot
// package PKCS#12). Nothing is stored server-side.
export type CertificateInput = {
  commonName: string;
  organization: string;
  organizationalUnit: string;
  country: string;
  email: string;
  validityDays: number;
  keyAlgorithm: "rsa2048" | "rsa3072" | "rsa4096" | "ec_p256";
  profile: "document_signing" | "code_signing" | "tls_server" | "client_auth";
  dnsNames: string[];
  pfxPassword: string;
  pfxEncoding: "modern" | "legacy";
};

export type CertificateResult = {
  subject: string;
  profile: string;
  keyAlgorithm: string;
  notBefore: string;
  notAfter: string;
  serialNumber: string;
  thumbprintSha1: string;
  thumbprintSha256: string;
  keyUsages: string[];
  extendedKeyUsages: string[];
  certificatePem: string;
  privateKeyPem: string;
  pfxBase64: string;
  pfxFileName: string;
};

export type UserInvite = {
  token: string;
  userId: string;
  username?: string;
  purpose: string;
  expiresAt: string;
  personalResourcesDeleted?: number;
  emailSent?: boolean;
};

export type AuthMode = "dev" | "entra";

export type CategoryCapabilities = {
  view: boolean;
  create: boolean;
  import: boolean;
  edit: boolean;
  reveal: boolean;
  launch: boolean;
  // Key Vault only: put a new value into Azure (keyvault.write).
  write?: boolean;
};

// Which parts of the Generator a user may use (rights generator.passwords,
// generator.keysandtokens, generator.keypairs, generator.certificates).
export type GeneratorCapabilities = {
  passwords: boolean;
  keysAndTokens: boolean;
  keypairs: boolean;
  certificates: boolean;
};

export type WorkspaceCapabilities = {
  categories: Record<string, CategoryCapabilities>;
  canViewActivity: boolean;
  canViewAudit: boolean;
  canViewAdmin: boolean;
  generator: GeneratorCapabilities;
  canViewGenerator: boolean;
};

// Per-user remembered generator settings, keyed by part ("password",
// "passphrase", "key", "token", "rsa", "ec", "ssh", "certificate"). The
// shape of each document is owned by the Generator page.
export type GeneratorPreferences = Record<string, Record<string, unknown>>;

// The session token itself never reaches page JavaScript — it lives in the
// httpOnly cookie the backend manages.
export type Session = {
  user: User;
  authMode: AuthMode;
  capabilities: WorkspaceCapabilities;
};

export type AdminConfig = {
  authMode: string;
  entraTenantId: string;
  entraClientId: string;
  entraAuthority: string;
  entraRedirectUri: string;
  entraGroupSource: string;
  entraClientSecretSet: boolean;
  entraConfigured: boolean;
  entraEnabled: boolean;
  azureReaderUseAmbientIdentity: boolean;
  keyVaultSources: KeyVaultSource[];
  keyVaultSourceCount: number;
  localGroupCount: number;
  directRightsRuleCount: number;
  appRegistrationNotificationPolicy: ExpiryNotificationPolicy;
  keyVaultNotificationPolicy: ExpiryNotificationPolicy;
  notificationEmailEnabled: boolean;
  notificationEmailHost: string;
  notificationEmailPort: number;
  notificationEmailUsername: string;
  notificationEmailPasswordSet: boolean;
  notificationEmailFrom: string;
  notificationEmailConfigured: boolean;
  shareNotificationsEnabled: boolean;
  appRegistrationAutoSyncEnabled: boolean;
  appRegistrationSyncIntervalMinutes: number;
  appRegistrationLastSyncedAt?: string;
  appRegistrationLastSyncStatus: string;
  appRegistrationLastSyncError: string;
  appRegistrationLastSyncSummary: string;
  rdpSigning: RDPSigningConfig;
};

export type RDPSigningConfig = {
  enabled: boolean;
  certificateConfigured: boolean;
  subject: string;
  thumbprintSha256: string;
  // False for a certificate from before the server signed profiles itself:
  // launchers received its key.
  keyStaysOnServer: boolean;
  generatedAt?: string;
  validUntil?: string;
};

export type KeyVaultSource = {
  name: string;
  vaultUrl: string;
  syncEnabled: boolean;
  syncIntervalMinutes: number;
  autoImportEnabled: boolean;
  // The workspace may write to this vault (create, new value, state).
  writeEnabled: boolean;
  defaultOwner: string;
  defaultOwnerTeam: string;
  defaultEnvironment: string;
  defaultDescription: string;
  defaultNotes: string;
  defaultAllowedGroups: string[];
  lastSyncedAt?: string;
  lastSyncStatus: string;
  lastSyncError: string;
  lastSyncSummary: string;
};

export type KeyVaultDiscoveredSecret = {
  id: string;
  name: string;
  vaultName: string;
  vaultUrl: string;
  contentType: string;
  notBefore?: string;
  expiresAt?: string;
  enabled: boolean;
};

export type KeyVaultDiscoverSourceResult = {
  source: KeyVaultSource;
  items: KeyVaultDiscoveredSecret[];
  error?: string;
};

export type KeyVaultDiscoverResult = {
  sources: KeyVaultDiscoverSourceResult[];
};

export type KeyVaultImportForm = {
  owner: string;
  ownerTeam: string;
  environment: string;
  description: string;
  notes: string;
  allowedGroups: string[];
  selectedSecretIds: string[];
};

export type KeyVaultImportItem = {
  vaultUrl: string;
  vaultName: string;
  objectName: string;
  secretId: string;
  contentType: string;
  notBefore?: string;
  expiresAt?: string;
  enabled: boolean;
};

// A vault an admin opened for writes from the workspace.
export type WritableKeyVaultSource = {
  name: string;
  vaultUrl: string;
};

// A value on its way to Azure Key Vault. It is never stored by the workspace.
export type KeyVaultSecretValueInput = {
  value: string;
  contentType: string;
  fileEncoding: "" | "utf-8" | "base64";
  fileName: string;
  inputMode: "typed" | "generated" | "file";
  enabled: boolean;
  notBefore?: string;
  expiresAt?: string;
};

export type KeyVaultCreateSecretInput = KeyVaultSecretValueInput & {
  vaultUrl: string;
  secretName: string;
  name: string;
  description: string;
  ownerTeam: string;
  environment: string;
  notes: string;
  allowedGroups: string[];
};

export type KeyVaultSecretStateInput = {
  enabled: boolean;
  notBefore?: string;
  expiresAt?: string;
};

// One version of a Key Vault secret, read live from Azure (never stored).
// createdBy is known only for versions written from the workspace.
export type KeyVaultSecretVersion = {
  version: string;
  current: boolean;
  pinned: boolean;
  enabled: boolean;
  contentType: string;
  notBefore?: string;
  expiresAt?: string;
  createdAt?: string;
  updatedAt?: string;
  createdBy?: string;
};

export type KeyVaultSyncSource = {
  vaultUrl: string;
  name: string;
  syncEnabled: boolean;
  due: boolean;
  lastSyncedAt?: string;
  lastSyncStatus: string;
  lastSyncError: string;
  lastSyncSummary: string;
  importedCount: number;
  updatedCount: number;
  removedCount: number;
  missingCount: number;
  skippedCount: number;
};

export type KeyVaultSyncResult = {
  attemptedSources: number;
  importedResources: number;
  updatedResources: number;
  removedResources: number;
  missingResources: number;
  // Secrets auto-import left alone because their object was archived.
  skippedResources: number;
  // Objects archived while their secret was missing, restored now it is back.
  restoredResources: number;
  automatic: boolean;
  sources: KeyVaultSyncSource[];
};

export type AppRegistrationCredential = {
  keyId: string;
  credentialType: string;
  displayName: string;
  startDateTime?: string;
  endDateTime?: string;
  hint: string;
  usage: string;
  lastSyncedAt?: string;
  notificationPolicyOverride?: ExpiryNotificationPolicy;
};

export type AppRegistrationOwner = {
  ownerId: string;
  ownerType: string;
  displayName: string;
  email: string;
};

export type AppRegistrationDiscoveredCredential = {
  keyId: string;
  displayName: string;
  type: string;
  startDateTime?: string;
  endDateTime?: string;
  hint: string;
  usage: string;
};

export type AppRegistrationDiscoveredOwner = {
  id: string;
  type: string;
  displayName: string;
  email: string;
  userPrincipalName?: string;
};

export type AppRegistrationDiscoveredApp = {
  id: string;
  appId: string;
  displayName: string;
  signInAudience: string;
  publisherDomain: string;
  owners: AppRegistrationDiscoveredOwner[];
  ownerError?: string;
  credentials: AppRegistrationDiscoveredCredential[];
};

export type AppRegistrationDiscoverResult = {
  items: AppRegistrationDiscoveredApp[];
};

export type AppRegistrationImportForm = {
  owner: string;
  ownerTeam: string;
  environment: string;
  description: string;
  notes: string;
  allowedGroups: string[];
  selectedApplicationIds: string[];
};

export type AppRegistrationSyncResult = {
  attemptedResources: number;
  updatedResources: number;
  removedResources: number;
  missingResources: number;
  expiringCredentials: number;
  expiredCredentials: number;
  automatic: boolean;
};

export type LocalGroup = {
  name: string;
  description: string;
  rights: string[];
  mappedExternalGroups: string[];
  assignedUserIds: string[];
};

export type LocalGroupForm = LocalGroup;

// Minimal sharing directory served to every authenticated user (the sharing
// picker needs group names and user identities without admin rights).
export type DirectoryUser = {
  id: string;
  name: string;
  email: string;
};

export type Directory = {
  groups: string[];
  users: DirectoryUser[];
};

export type ResourceType =
  | "rdp"
  | "ssh"
  | "web_portal"
  | "shared_secret"
  | "key_vault_secret"
  | "app_registration";

export type SourceKind = "manual" | "azure_key_vault" | "entra_app_registration";
export type SecretMode = "inline" | "external_reference" | "prompt_on_launch" | "none";

export type ResourceSummary = {
  id: string;
  name: string;
  type: ResourceType;
  category: string;
  personal: boolean;
  description: string;
  owner: string;
  ownerUserId: string;
  ownerTeam: string;
  environment: string;
  status: string;
  folderPath: string;
  launchMode: string;
  sourceKind: SourceKind;
  targetHost: string;
  targetPort?: number;
  targetUrl: string;
  targetSystem: string;
  username: string;
  connectionDomain: string;
  vaultName: string;
  objectName: string;
  provider: string;
  applicationId: string;
  credentialExpiresAt?: string;
  expiresAt?: string;
  launchAllowed: boolean;
  revealAllowed: boolean;
  copyAllowed: boolean;
  allowedGroups: string[];
  allowedUsers: string[];
  createdAt: string;
  updatedAt: string;
  archivedAt?: string;
};

export type VisibleResourceSummary = ResourceSummary & {
  categoryAccessRight: string;
  visibilityScope: "administrator" | "owner" | "owner_team" | "personal" | "everyone" | "matched_groups" | "matched_user";
  matchedLocalGroups: string[];
};

export type Resource = ResourceSummary & {
  sourceObjectId: string;
  lastSyncedAt?: string;
  notes: string;
  objectType: string;
  objectVersion: string;
  contentType: string;
  // Key Vault: Azure `nbf` (active from), synced like expiresAt.
  notBefore?: string;
  tenantId: string;
  clientId: string;
  credentialType: string;
  displayNameExternal: string;
  linkedSecretRef: string;
  secret: {
    mode: SecretMode;
    reference: string;
    hasValue: boolean;
  };
  connectionAdminSession: boolean;
  connectionAutomaticLogon: boolean;
  connectionWindowMode: string;
  connectionUseMultipleMonitors: boolean;
  connectionShowConnectionBar: boolean;
  connectionScreenMode: string;
  connectionMacAddress: string;
  connectionGatewayHost: string;
  appNotificationPolicyOverride?: ExpiryNotificationPolicy;
  appCredentials?: AppRegistrationCredential[];
  appOwners?: AppRegistrationOwner[];
};

export type NotificationChannel = "in_app" | "email";

export type ExpiryNotificationPolicy = {
  enabled: boolean;
  reminderDays: number[];
  channels: NotificationChannel[];
};

export type AppRegistrationCredentialPolicyInput = {
  keyId: string;
  policy?: ExpiryNotificationPolicy;
};

// "expiry": a credential / secret expiry reminder. "share": someone shared an
// object with this user; the credential fields are empty.
export type NotificationKind = "expiry" | "share";

export type UserNotification = {
  id: string;
  kind: NotificationKind;
  userId: string;
  resourceId: string;
  resourceName: string;
  credentialKeyId: string;
  credentialDisplayName: string;
  credentialType: string;
  credentialEndDateTime?: string;
  reminderDay: number;
  title: string;
  body: string;
  channels: NotificationChannel[];
  readAt?: string;
  emailStatus: string;
  emailSentAt?: string;
  emailError: string;
  createdAt: string;
};

export type NotificationDeliveryRecord = {
  id: string;
  kind: NotificationKind;
  userId: string;
  userName: string;
  userEmail: string;
  resourceId: string;
  resourceName: string;
  credentialKeyId: string;
  credentialDisplayName: string;
  credentialType: string;
  reminderDay: number;
  title: string;
  emailStatus: string;
  emailSentAt?: string;
  emailError: string;
  createdAt: string;
};

export type ArchivedResourceSummary = ResourceSummary & {
  archivedBy: string;
  archivedReason: string;
  archivedEventAt?: string;
};

export type ResourceForm = {
  name: string;
  type: ResourceType;
  personal: boolean;
  description: string;
  owner: string;
  // Honored by the backend only for admins; forced to the creator otherwise.
  ownerUserId: string;
  ownerTeam: string;
  environment: string;
  status: string;
  folderPath: string;
  launchMode: string;
  sourceKind: SourceKind;
  sourceObjectId: string;
  lastSyncedAt?: string;
  notes: string;
  targetHost: string;
  targetPort?: number;
  targetUrl: string;
  targetSystem: string;
  username: string;
  connectionDomain: string;
  connectionAdminSession: boolean;
  connectionAutomaticLogon: boolean;
  connectionWindowMode: string;
  connectionUseMultipleMonitors: boolean;
  connectionShowConnectionBar: boolean;
  connectionScreenMode: string;
  connectionMacAddress: string;
  connectionGatewayHost: string;
  vaultName: string;
  objectName: string;
  objectType: string;
  objectVersion: string;
  contentType: string;
  expiresAt?: string;
  provider: string;
  applicationId: string;
  tenantId: string;
  clientId: string;
  credentialType: string;
  credentialExpiresAt?: string;
  displayNameExternal: string;
  linkedSecretRef: string;
  launchAllowed: boolean;
  revealAllowed: boolean;
  copyAllowed: boolean;
  allowedGroups: string[];
  allowedUsers: string[];
  secretMode: SecretMode;
  secretValue: string;
  secretReference: string;
};

export type AuditEvent = {
  id: string;
  eventType: string;
  userId: string;
  userName: string;
  resourceId?: string;
  resourceName?: string;
  metadata: Record<string, unknown>;
  createdAt: string;
};

export type RevealResult = {
  resourceId: string;
  secretMode: SecretMode;
  secretValue?: string;
  secretReference?: string;
};

export type LaunchPayload = {
  resourceId: string;
  resourceType: ResourceType;
  method: string;
  target: string;
  command?: string;
  url?: string;
  metadata: Record<string, unknown>;
};

export type DownloadArtifact = {
  name: string;
  category: string;
  version?: string;
  sizeBytes: number;
  modifiedAt?: string;
  downloadUrl: string;
};

export type LauncherRuntime = {
  requiredVersion: string;
  statusUrl: string;
  launchUrl: string;
  downloadUrl: string;
  downloads: DownloadArtifact[];
  // Browsable archive of older launcher builds (GitHub Releases); absent for local/blob sources.
  releasesUrl?: string;
};

export type BrowserExtensionRuntime = {
  requiredVersion: string;
  browser: string;
  downloadUrl: string;
  packages: BrowserExtensionPackage[];
};

export type BrowserExtensionPackage = {
  id: string;
  browser: string;
  variant?: string;
  label: string;
  status: string;
  packageType: string;
  downloadUrl?: string;
  installUrl?: string;
  actionLabel: string;
  notes: string;
  files: DownloadArtifact[];
};

export type BrowserExtensionConnectToken = {
  token: string;
  user: User;
  authMode: AuthMode;
  expiresAt: string;
};

export type LauncherLocalStatus = {
  version: string;
  ready: boolean;
  // Reported by launcher >= 0.6.0; older builds omit them.
  platform?: string;
  capabilities?: Record<string, boolean | string>;
};

export type ConnectionCredentialOverride = {
  connectionId: string;
  passwordResourceId: string;
  passwordResourceName: string;
  username: string;
  personal: boolean;
  updatedAt?: string;
};

// Object mentions in notes. The stored form is a token inside the plain-text
// notes column; these types cover the "@" picker and the per-viewer resolution
// of tokens already stored. See .dev-notes/rdp-credential-handoff-plan.md §5.3.
export type MentionCandidate = {
  resourceId: string;
  category: string;
  type: ResourceType;
  name: string;
  username?: string;
  folderPath?: string;
};

// accessible — openable, name and username returned.
// denied      — not openable; the NAME is disclosed on purpose so the note stays
//               coherent for a wider audience than the credential itself.
// hidden      — nothing disclosed, not even the name (personal, archived, gone).
export type MentionState = "accessible" | "denied" | "hidden";

export type MentionTarget = {
  resourceId: string;
  category?: string;
  state: MentionState;
  name?: string;
  username?: string;
  type?: ResourceType;
};
