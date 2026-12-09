import { useEffect, useRef, useState } from "react";
import { api, ApiError, sessionExpiredMessage, setUnauthenticatedHandler } from "./api/client";
import { ResourceFormModal } from "./modals/ResourceFormModal";
import { AdminConfigModal } from "./modals/AdminConfigModal";
import { ChangePasswordModal } from "./modals/ChangePasswordModal";
import { VaultUnlockModal } from "./modals/VaultUnlockModal";
import { VaultSettingsModal } from "./modals/VaultSettingsModal";
import { SessionsModal } from "./modals/SessionsModal";
import { GeneratorPage } from "./pages/GeneratorPage";
import { useSessions } from "./hooks/useSessions";
import { NotificationPolicyModal } from "./modals/NotificationPolicyModal";
import { KeyVaultSourcesModal } from "./modals/KeyVaultSourcesModal";
import { KeyVaultImportModal } from "./modals/KeyVaultImportModal";
import { AppRegistrationImportModal } from "./modals/AppRegistrationImportModal";
import { clearRequestedResourceId, currentView, landingView, requestedResourceId, type View } from "./navigation";
import { useAuth, authTokenStorageKey } from "./hooks/useAuth";
import { filterCatalogItems, filterArchivedKeyVaultItems, defaultFilters, type Filters } from "./catalogFilter";
import { keyVaultSecretKey } from "./keyVault";
import { ownsResource } from "./resourceMeta";
import { WorkspaceSidebar } from "./components/WorkspaceSidebar";
import { WorkspaceTopbar } from "./components/WorkspaceTopbar";
import { useLauncher } from "./hooks/useLauncher";
import { useBrowserExtension } from "./hooks/useBrowserExtension";
import { useVault } from "./hooks/useVault";
import { useResourceActions } from "./hooks/useResourceActions";
import { useNotifications } from "./hooks/useNotifications";
import { useAdminUsers } from "./hooks/useAdminUsers";
import { useAdminConfig, defaultAppRegistrationNotificationPolicy } from "./hooks/useAdminConfig";
import { useKeyVaultAdmin, closedKeyVaultModalState } from "./hooks/useKeyVaultAdmin";
import { useAppRegistrationAdmin, closedAppRegistrationModalState } from "./hooks/useAppRegistrationAdmin";
import { useKeyVaultWrites } from "./hooks/useKeyVaultWrites";
import { KeyVaultCreateSecretModal, KeyVaultSetValueModal, KeyVaultStateModal } from "./modals/KeyVaultSecretModals";
import { ActivityPage } from "./pages/ActivityPage";
import { ArchivedKeyVaultPage } from "./pages/ArchivedKeyVaultPage";
import { AuditPage } from "./pages/AuditPage";
import { CatalogPage } from "./pages/CatalogPage";
import { LocalGroupsAdminPage } from "./pages/LocalGroupsAdminPage";
import { LoginPage } from "./pages/LoginPage";
import { ResourceDetailPage } from "./pages/ResourceDetailPage";
import { UserAccessAdminPage } from "./pages/UserAccessAdminPage";
import { AzureAdminSection } from "./pages/AzureAdminSection";
import { NotificationsAdminSection } from "./pages/NotificationsAdminSection";
import { ConnectionsAdminSection } from "./pages/ConnectionsAdminSection";
import { DiagnosticsAdminSection } from "./pages/DiagnosticsAdminSection";
import { LauncherDownloadsModal } from "./modals/LauncherDownloadsModal";
import { BrowserExtensionManagerModal } from "./modals/BrowserExtensionManagerModal";
import { MentionObjectModal } from "./modals/MentionObjectModal";
import { BrowserExtensionConnectModal } from "./modals/BrowserExtensionConnectModal";
import { RevealSecretModal } from "./modals/RevealSecretModal";
import "./styles/app.css";
import type {
  ArchivedResourceSummary,
  AuditEvent,
  Directory,
  MentionTarget,
  Resource,
  ResourceForm,
  ResourceSummary
} from "./types";
import {
  categoryForType,
  filterCategoryItems,
  type WorkspaceCategory
} from "./workspaceCategories";

type AdminSection = "users" | "groups" | "azure" | "connections" | "notifications" | "model" | "diagnostics";
type FormState =
  | { mode: "closed" }
  | { mode: "create"; draftType: ResourceForm["type"] }
  | { mode: "edit" };
const closedFormState: FormState = { mode: "closed" };
const availableRights = [
  "connections.read",
  "connections.edit",
  "connections.create",
  "keyvault.read",
  "keyvault.edit",
  "keyvault.write",
  "appregistrations.read",
  "appregistrations.edit",
  "passwords.read",
  "passwords.edit",
  "passwords.create",
  "generator.passwords",
  "generator.keysandtokens",
  "generator.keypairs",
  "generator.certificates",
  "audit.read",
  "admin.access"
] as const;

// Events are stored forever; the UI pages through them AUDIT_PAGE_SIZE at a time.
const AUDIT_PAGE_SIZE = 100;

export default function App() {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string>();
  // The object mention whose read-only quick view is open, if any.
  const [openMention, setOpenMention] = useState<MentionTarget | null>(null);
  // A mentioned Key Vault secret reuses the Key Vault module's own reveal modal
  // rather than a bespoke view — one popup per kind of object, everywhere.
  const [mentionReveal, setMentionReveal] = useState<{ title: string; value: string } | null>(null);
  const [mentionRevealCopyMessage, setMentionRevealCopyMessage] = useState<string>();
  const {
    loginOptions,
    setLoginOptions,
    session,
    setSession,
    booting,
    inviteToken,
    signIn,
    acceptInvite,
    changePassword,
    refreshCurrentSession,
    handleMicrosoftSignIn
  } = useAuth({ setBusy, setMessage });
  const {
    sessions: sessionList,
    openSessions,
    closeSessions,
    revokeSession,
    revokeOtherSessions,
    reset: resetSessions
  } = useSessions({
    session,
    setBusy,
    setMessage,
    onCurrentSessionRevoked: () => {
      // The server deleted the row and cleared the cookie; mirror a sign-out
      // locally without calling logout again.
      clearWorkspaceState();
      setMessage("Signed out");
    }
  });
  const [allResources, setAllResources] = useState<ResourceSummary[]>([]);
  const [selectedResourceId, setSelectedResourceId] = useState<string>();
  // A record the workspace has been asked to open by id alone — from an expiry
  // reminder email or the notification centre. Kept in state rather than acted
  // on immediately because resolving it needs the catalog loaded, and because
  // the category hash and the selection land on different renders.
  const [pendingResourceId, setPendingResourceId] = useState<string>(() => requestedResourceId());
  const [selectedResource, setSelectedResource] = useState<Resource>();
  const [formState, setFormState] = useState<FormState>(closedFormState);
  const {
    launcherRuntime,
    setLauncherRuntime,
    launcherDownloadsOpen,
    setLauncherDownloadsOpen,
    refreshLauncherStatus
  } = useLauncher({ selectedResource });
  const {
    vaultPrompt,
    setVaultPrompt,
    passkeyCapable,
    vaultUnlocked,
    vaultSettings,
    guardVaultLocked,
    openVaultSettings,
    closeVaultSettings,
    lockVault,
    unlockFromSettings,
    addVaultPassphrase,
    addVaultPasskey,
    removeVaultMethod,
    renameVaultPasskey,
    submitVaultPassphrase,
    submitVaultPasskey,
    reset: resetVault
  } = useVault({ session, setBusy, setMessage });
  const {
    passwordOptions,
    connectionOverride,
    reveal,
    setReveal,
    launch,
    setLaunch,
    launching,
    revealCopyMessage,
    handleReveal,
    handleRevealStoredPassword,
    handleRevealOverridePassword,
    handleRevealMentionedObject,
    mentionTargets,
    handleCopyRevealSecret,
    handleLaunch,
    handleSaveConnectionOverride,
    handleClearConnectionOverride,
    handleCreate,
    handleUpdate,
    handleArchive,
    handleRestoreArchivedResource,
    reset: resetResourceActions
  } = useResourceActions({
    session,
    setBusy,
    setMessage,
    selectedResourceId,
    setSelectedResourceId,
    selectedResource,
    setSelectedResource,
    guardVaultLocked,
    launcherRuntime,
    setLauncherRuntime,
    refreshLauncherStatus,
    loadAllResources,
    loadResource,
    loadActivity,
    loadAudit,
    loadArchivedResources,
    closeResourceForm: () => setFormState(closedFormState)
  });
  const {
    browserExtensionRuntime,
    browserExtensionManagerOpen,
    setBrowserExtensionManagerOpen,
    browserExtensionConnectState,
    setBrowserExtensionConnectState,
    handlePrepareBrowserExtensionSession,
    visibleBrowserPackages,
    currentBrowserPackage
  } = useBrowserExtension({ session, setBusy, setMessage });
  const [activity, setActivity] = useState<AuditEvent[]>([]);
  const {
    notifications,
    loadNotifications,
    handleMarkNotificationRead,
    handleMarkAllNotificationsRead,
    notificationPolicyModalState,
    setNotificationPolicyModalState,
    handleSaveNotificationPolicyOverride
  } = useNotifications({ session, setBusy, setMessage, setSelectedResource, setAllResources });
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [auditHasMore, setAuditHasMore] = useState(false);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditEventTypes, setAuditEventTypes] = useState<string[]>([]);
  const [auditFilters, setAuditFilters] = useState({ query: "", eventType: "" });
  const {
    adminConfig,
    loadAdminConfig,
    adminForm,
    setAdminForm,
    adminModalOpen,
    setAdminModalOpen,
    notificationAdminForm,
    setNotificationAdminForm,
    notificationDeliveries,
    loadNotificationDeliveries,
    applyAdminConfigResponse,
    handleSaveAdminConfig,
    handleSaveNotificationAdminConfig,
    handleRefreshNotificationDeliveries,
    handleGenerateRDPSigningTestCertificate,
    handleReplaceRDPSigningCertificate,
    reset: resetAdminConfig
  } = useAdminConfig({
    session,
    setBusy,
    setMessage,
    onEntraHint: (microsoftLoginHint) => setLoginOptions((current) => ({ ...current, microsoftLoginHint }))
  });
  const [archivedResources, setArchivedResources] = useState<ArchivedResourceSummary[]>([]);
  const {
    localGroups,
    knownUsers,
    selectedAdminUserId,
    setSelectedAdminUserId,
    selectedAdminUser,
    selectedAdminUserResources,
    selectedAdminUserSessions,
    handleRevokeAdminUserSession,
    handleRevokeAllAdminUserSessions,
    loadLocalGroups,
    loadKnownUsers,
    handleSaveLocalGroup,
    handleSaveAdminUserAccess,
    handleCreateAdminUser,
    handleResetAdminUserPassword,
    handleDeleteAdminUser,
    reset: resetAdminUsers
  } = useAdminUsers({
    session,
    setBusy,
    setMessage,
    loadAllResources,
    loadAudit,
    refreshCurrentSession,
    onForcedSignOut
  });
  const {
    keyVaultDiscoveries,
    loadKeyVaultDiscoveries,
    keyVaultImportForm,
    setKeyVaultImportForm,
    keyVaultViewMode,
    setKeyVaultViewMode,
    selectedArchivedKeyVaultId,
    setSelectedArchivedKeyVaultId,
    keyVaultSyncing,
    keyVaultModalState,
    setKeyVaultModalState,
    importedKeyVaultSecrets,
    handleSyncKeyVault,
    handleSaveKeyVaultSources,
    openKeyVaultImport,
    handleImportKeyVaultSecret,
    reset: resetKeyVaultAdmin
  } = useKeyVaultAdmin({
    session,
    setBusy,
    setMessage,
    adminForm,
    allResources,
    applyAdminConfigResponse,
    loadAdminConfig,
    loadArchivedResources,
    loadAllResources,
    loadActivity,
    loadAudit,
    loadResource,
    selectedResourceId,
    setSelectedResourceId,
    setSelectedResource,
    setReveal,
    setLaunch
  });
  const {
    appRegistrationDiscoveries,
    loadAppRegistrationDiscoveries,
    appRegistrationImportForm,
    setAppRegistrationImportForm,
    appRegistrationSyncing,
    appRegistrationModalState,
    setAppRegistrationModalState,
    importedAppRegistrationIds,
    handleSyncAppRegistrations,
    openAppRegistrationImport,
    handleImportAppRegistrations,
    reset: resetAppRegistrationAdmin
  } = useAppRegistrationAdmin({
    session,
    setBusy,
    setMessage,
    adminConfig,
    adminForm,
    allResources,
    loadAdminConfig,
    loadArchivedResources,
    loadAllResources,
    loadActivity,
    loadAudit,
    loadNotifications,
    loadResource,
    selectedResourceId,
    setSelectedResourceId,
    setSelectedResource,
    setReveal,
    setLaunch
  });
  const keyVaultWrites = useKeyVaultWrites({
    session,
    setBusy,
    setMessage,
    loadAllResources,
    loadResource,
    loadActivity,
    setSelectedResourceId,
    showReveal: setReveal
  });
  const [filters, setFilters] = useState<Filters>(defaultFilters);
  // Sharing directory (group names + minimal user records) for the resource
  // form's visibility picker — available to every user, unlike the admin lists.
  const [directory, setDirectory] = useState<Directory>({ groups: [], users: [] });
  const [view, setView] = useState<View>(currentView());
  const [adminSection, setAdminSection] = useState<AdminSection>("users");
  const [changePasswordOpen, setChangePasswordOpen] = useState(false);
  const previousViewRef = useRef<View | null>(null);
  const previousAdminSectionRef = useRef<AdminSection | null>(null);

  const user = session?.user ?? null;

  useEffect(() => {
    const onHashChange = () => setView(currentView());
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    if (view === "admin") {
      setAdminSection("users");
    }
  }, [view]);

  useEffect(() => {
    if (previousViewRef.current === null) {
      previousViewRef.current = view;
      previousAdminSectionRef.current = adminSection;
      return;
    }

    const viewChanged = previousViewRef.current !== view;
    const adminSectionChanged = view === "admin" && previousAdminSectionRef.current !== adminSection;

    if (viewChanged || adminSectionChanged) {
      setMessage(undefined);
    }

    previousViewRef.current = view;
    previousAdminSectionRef.current = adminSection;
  }, [view, adminSection]);

  useEffect(() => {
    if (!user) {
      return;
    }
    void loadWorkspaceData();
  }, [user]);

  // Shared local teardown for every way a session ends (sign-out, expiry,
  // forced sign-out after an access change). Does NOT touch the server —
  // callers decide whether an authLogout call makes sense.
  function clearWorkspaceState() {
    localStorage.removeItem(authTokenStorageKey);
    setBrowserExtensionManagerOpen(false);
    setLauncherDownloadsOpen(false);
    setBrowserExtensionConnectState(null);
    resetVault();
    resetSessions();
    setSession(null);
    setAllResources([]);
    setSelectedResourceId(undefined);
    setSelectedResource(undefined);
    resetResourceActions();
    setActivity([]);
    setAudit([]);
    setAuditHasMore(false);
    setAuditTotal(0);
    setAuditEventTypes([]);
    setAuditFilters({ query: "", eventType: "" });
    resetAdminConfig();
    setArchivedResources([]);
    resetAdminUsers();
    setDirectory({ groups: [], users: [] });
    resetKeyVaultAdmin();
    resetAppRegistrationAdmin();
    setFilters(defaultFilters);
    setView("connections");
    setFormState(closedFormState);
    window.location.hash = "";
  }

  function signOut() {
    if (session) {
      void api.authLogout();
    }
    clearWorkspaceState();
    setMessage(undefined);
  }

  // Central reaction to a 401 on any workspace endpoint: the cookie session
  // is gone (expiry, server restart), so drop the stale "signed-in" UI and
  // land on the login page with an explanation instead of leaving the user
  // on a screen where every decrypt/reveal fails with "unauthenticated".
  function handleSessionExpired() {
    if (!session) {
      return;
    }
    clearWorkspaceState();
    setMessage(sessionExpiredMessage);
  }

  // The API client keeps one handler across renders; route it through refs
  // so it always sees the current session state.
  const sessionRef = useRef(session);
  sessionRef.current = session;
  const sessionExpiredRef = useRef(handleSessionExpired);
  sessionExpiredRef.current = handleSessionExpired;

  useEffect(() => {
    setUnauthenticatedHandler(() => sessionExpiredRef.current());
    return () => setUnauthenticatedHandler(null);
  }, []);

  // After long inactivity the expiry should surface the moment the user comes
  // back, not on their first click. authMe is exempt from the client's global
  // 401 handling (a 401 there is normal while signed out), so check explicitly.
  const lastAuthRecheckRef = useRef(0);
  useEffect(() => {
    async function recheckSession() {
      if (document.visibilityState !== "visible" || !sessionRef.current) {
        return;
      }
      const now = Date.now();
      if (now - lastAuthRecheckRef.current < 60_000) {
        return;
      }
      lastAuthRecheckRef.current = now;
      try {
        await api.authMe();
      } catch (error) {
        // Only a definite 401 ends the session — a network blip must not
        // throw the user out of a working workspace.
        if (error instanceof ApiError && error.status === 401) {
          sessionExpiredRef.current();
        }
      }
    }
    function onReturnToApp() {
      void recheckSession();
    }
    document.addEventListener("visibilitychange", onReturnToApp);
    window.addEventListener("focus", onReturnToApp);
    return () => {
      document.removeEventListener("visibilitychange", onReturnToApp);
      window.removeEventListener("focus", onReturnToApp);
    };
  }, []);

  async function loadWorkspaceData() {
    if (!session) {
      return;
    }

    try {
      setBusy(true);
      await Promise.all([
        loadAllResources(),
        loadActivity(),
        loadNotifications(),
        loadDirectory(),
        session.capabilities.canViewAudit ? loadAudit() : Promise.resolve(),
        session.capabilities.canViewAdmin
          ? Promise.all([
              loadAdminConfig(),
              loadArchivedResources(),
              loadLocalGroups(),
              loadKnownUsers(),
              loadNotificationDeliveries()
            ])
          : Promise.resolve()
      ]);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Failed to load workspace");
    } finally {
      setBusy(false);
    }
  }

  async function loadAllResources(): Promise<ResourceSummary[]> {
    const response = await api.listResources(new URLSearchParams());
    setAllResources(response.items);
    return response.items;
  }

  async function loadDirectory() {
    setDirectory(await api.getDirectory());
  }

  async function loadResource(id: string) {
    try {
      const item = await api.getResource(id);
      setSelectedResource(item);
      setReveal(null);
      setLaunch(null);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Failed to load resource");
    }
  }

  async function loadActivity() {
    const response = await api.myActivity();
    setActivity(response.items);
  }

  async function loadAudit(filters = auditFilters) {
    const response = await api.listAudit({
      limit: AUDIT_PAGE_SIZE,
      offset: 0,
      query: filters.query,
      eventType: filters.eventType
    });
    setAudit(response.items);
    setAuditTotal(response.total);
    setAuditEventTypes(response.eventTypes);
    setAuditHasMore(response.items.length < response.total);
  }

  async function loadOlderAudit() {
    if (!session) {
      return;
    }
    const response = await api.listAudit({
      limit: AUDIT_PAGE_SIZE,
      offset: audit.length,
      query: auditFilters.query,
      eventType: auditFilters.eventType
    });
    setAudit((current) => {
      const seen = new Set(current.map((item) => item.id));
      const merged = [...current, ...response.items.filter((item) => !seen.has(item.id))];
      setAuditHasMore(merged.length < response.total);
      return merged;
    });
    setAuditTotal(response.total);
  }

  function handleAuditFiltersChange(filters: { query: string; eventType: string }) {
    setAuditFilters(filters);
    if (session?.capabilities.canViewAudit) {
      void loadAudit(filters);
    }
  }

  async function loadArchivedResources() {
    const response = await api.listArchivedResources();
    setArchivedResources(response.items);
  }

  // Invoked by useAdminUsers when refreshing the current user's own session
  // fails after an access change: clear everything App still owns (the hook
  // clears its own state before calling this).
  function onForcedSignOut(failureMessage: string) {
    // JS cannot drop the httpOnly cookie itself — invalidate the session
    // server-side, which also clears the cookie.
    void api.authLogout();
    clearWorkspaceState();
    setMessage(failureMessage);
  }

  const visibleCategories = (["connections", "keyvault", "appregistrations", "passwords"] as WorkspaceCategory[]).filter(
    (category) => session?.capabilities.categories[category]?.view
  );
  const categoryView: WorkspaceCategory | null =
    view === "generator" || view === "activity" || view === "audit" || view === "admin" ? null : view;
  const categoryItems = categoryView ? filterCategoryItems(allResources, categoryView) : [];
  const currentItems = filterCatalogItems(categoryItems, filters);
  const archivedKeyVaultItems = archivedResources.filter((item) => item.type === "key_vault_secret");
  // Newest archive first, like the backend's lookup.
  const archivedKeyVaultReasons = new Map<string, string>();
  for (const item of archivedKeyVaultItems) {
    const key = keyVaultSecretKey(item.vaultName ?? "", item.objectName ?? "");
    if (item.vaultName && item.objectName && !archivedKeyVaultReasons.has(key)) {
      archivedKeyVaultReasons.set(key, item.archivedReason);
    }
  }
  const currentArchivedKeyVaultItems = filterArchivedKeyVaultItems(archivedKeyVaultItems, filters);
  useEffect(() => {
    clearRequestedResourceId();
  }, []);

  // Which vaults take writes decides the Key Vault buttons; re-read on every
  // visit since an admin can change it at any time.
  useEffect(() => {
    if (categoryView === "keyvault") {
      void keyVaultWrites.loadWritableSources();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [categoryView, session]);

  // Two hops on purpose: move to the category that actually lists the record
  // first (a Key Vault secret is not in #appregistrations), then select it once
  // that view is live — selecting it before the hash lands would be undone by
  // the effect below, which drops any selection missing from the current
  // category.
  useEffect(() => {
    if (!pendingResourceId) {
      return;
    }
    const target = allResources.find((item) => item.id === pendingResourceId);
    if (!target) {
      // A loaded catalog without the record means it is gone or not visible to
      // this user, which is worth saying rather than silently ignoring.
      if (allResources.length > 0) {
        setPendingResourceId("");
        setMessage("The linked object is no longer available to you.");
      }
      return;
    }
    const category = categoryForType(target.type);
    if (!visibleCategories.includes(category)) {
      setPendingResourceId("");
      setMessage("The linked object is no longer available to you.");
      return;
    }
    if (view !== category) {
      window.location.hash = `#${category}`;
      return;
    }
    // A filter left over from browsing would hide the record, and the effect
    // below then drops the selection as "not in the current list".
    setFilters(defaultFilters);
    setSelectedResourceId(pendingResourceId);
    setPendingResourceId("");
  }, [pendingResourceId, allResources, view, visibleCategories]);

  // Views the signed-in user may not open fall back to their landing view.
  // Nothing runs before the session is known: with no capabilities loaded yet
  // every view looks forbidden, and redirecting then sent everyone to
  // #activity before their real sidebar had a chance to exist.
  useEffect(() => {
    if (!session) {
      return;
    }
    const forbidden =
      (view === "admin" && !session.capabilities.canViewAdmin) ||
      (view === "audit" && !session.capabilities.canViewAudit) ||
      (view === "activity" && !session.capabilities.canViewActivity) ||
      (view === "generator" && !session.capabilities.canViewGenerator) ||
      (categoryView !== null && !visibleCategories.includes(categoryView));
    if (forbidden) {
      window.location.hash = `#${landingView(session.capabilities)}`;
    }
  }, [session, view, categoryView, visibleCategories]);

  useEffect(() => {
    if (!categoryView) {
      return;
    }
    setFilters(defaultFilters);
  }, [categoryView]);

  useEffect(() => {
    if (categoryView !== "keyvault" || keyVaultViewMode !== "archived") {
      return;
    }
    if (!selectedArchivedKeyVaultId && currentArchivedKeyVaultItems.length > 0) {
      setSelectedArchivedKeyVaultId(currentArchivedKeyVaultItems[0].id);
      return;
    }
    if (selectedArchivedKeyVaultId && !currentArchivedKeyVaultItems.some((item) => item.id === selectedArchivedKeyVaultId)) {
      setSelectedArchivedKeyVaultId(currentArchivedKeyVaultItems[0]?.id);
    }
  }, [categoryView, keyVaultViewMode, currentArchivedKeyVaultItems, selectedArchivedKeyVaultId]);

  useEffect(() => {
    if (view === "generator" || view === "activity" || view === "audit" || view === "admin") {
      return;
    }
    if (!visibleCategories.includes(view)) {
      // The redirect effect above moves the user away; nothing to select here.
      return;
    }
    if (!selectedResourceId && currentItems.length > 0) {
      setSelectedResourceId(currentItems[0].id);
      return;
    }
    if (selectedResourceId && !currentItems.some((item) => item.id === selectedResourceId)) {
      setSelectedResourceId(currentItems[0]?.id);
    }
  }, [view, visibleCategories, currentItems, selectedResourceId]);

  useEffect(() => {
    setFormState(closedFormState);
  }, [view]);

  function defaultTypeForCategory(category: WorkspaceCategory): ResourceForm["type"] {
    switch (category) {
      case "connections":
        return "ssh";
      case "passwords":
        return "shared_secret";
      case "keyvault":
        return "key_vault_secret";
      case "appregistrations":
        return "app_registration";
    }
  }

  function createLabelForCategory(category: WorkspaceCategory): string {
    switch (category) {
      case "connections":
        return "Create connection";
      case "passwords":
        return "Create password";
      case "keyvault":
        return "Import Key Vault object";
      case "appregistrations":
        return "Import app registration";
    }
  }

  function canCreateInCategory(category: WorkspaceCategory): boolean {
    const capabilities = session?.capabilities.categories[category];
    if (!capabilities) {
      return false;
    }
    // Passwords and connections are self-service: the create capability alone
    // is enough (connections.create makes the creator the owner, shared by default).
    if (category === "passwords" || category === "connections") {
      return Boolean(capabilities.create);
    }
    return Boolean(session?.user.isAdmin && (capabilities.create || capabilities.import));
  }

  const adminSections: Array<{ id: AdminSection; label: string }> = [
    { id: "users", label: "Users" },
    { id: "groups", label: "Groups" },
    { id: "azure", label: "Azure" },
    { id: "connections", label: "Connections" },
    { id: "notifications", label: "Notifications" },
    { id: "model", label: "Model" },
    { id: "diagnostics", label: "Diagnostics" }
  ];

  if (booting) {
    return (
      <div className="loading-screen">
        <div className="loading-card">
          <p className="eyebrow">Access Workspace</p>
          <h1>Preparing workspace</h1>
          <p className="section-copy">Loading saved session state and backend access policy.</p>
        </div>
      </div>
    );
  }

  if (!session) {
    return (
      <LoginPage
        loading={busy}
        message={message}
        microsoftEnabled={loginOptions.microsoftLoginHint}
        inviteToken={inviteToken || undefined}
        onSignIn={signIn}
        onMicrosoftSignIn={handleMicrosoftSignIn}
        onAcceptInvite={acceptInvite}
      />
    );
  }

  const currentUser = session.user;

  // Mirrors the backend's canRevealConnectionSecret: owners and admins always,
  // everyone else only when the connection opts in. Copy and reveal are one
  // permission, so either field counts. Kept in step with the backend so the UI
  // never offers a reveal the API will refuse.
  const canRevealSelectedConnectionSecret = Boolean(
    selectedResource &&
      selectedResource.category === "connections" &&
      session.capabilities.categories.connections?.reveal &&
      (ownsResource(selectedResource, session.user) ||
        (!selectedResource.personal && session.user.isAdmin) ||
        selectedResource.revealAllowed ||
        selectedResource.copyAllowed)
  );

  // A mentioned Key Vault secret opens the same reveal modal the Key Vault module
  // uses — it holds no username and no stored value, so the saved-password view
  // would be describing something it is not. Saved passwords, and anything the
  // viewer may not open, use the quick view.
  async function handleOpenMention(target: MentionTarget) {
    if (target.category === "keyvault" && target.state === "accessible") {
      const value = await handleRevealMentionedObject(target.resourceId);
      if (!value) {
        return;
      }
      setMentionRevealCopyMessage(undefined);
      setMentionReveal({ title: target.name ?? "Revealed secret", value });
      return;
    }
    setOpenMention(target);
  }

  async function handleCopyMentionReveal() {
    if (!mentionReveal) {
      return;
    }
    try {
      await navigator.clipboard.writeText(mentionReveal.value);
      setMentionRevealCopyMessage("Secret copied to clipboard");
    } catch {
      setMentionRevealCopyMessage("Copying the secret failed");
    }
  }

  return (
    <div className="workspace-shell">
      <WorkspaceSidebar view={view} visibleCategories={visibleCategories} capabilities={session.capabilities} />

      <main className="workspace-main">
        <WorkspaceTopbar
          view={view}
          currentUser={currentUser}
          canViewPasswords={session.capabilities.categories.passwords.view}
          showKeyVaultViewToggle={categoryView === "keyvault" && session.user.isAdmin}
          keyVaultViewMode={keyVaultViewMode}
          onKeyVaultViewModeChange={setKeyVaultViewMode}
          notifications={notifications}
          onMarkNotificationRead={handleMarkNotificationRead}
          onMarkAllNotificationsRead={handleMarkAllNotificationsRead}
          onOpenNotificationResource={(resourceId) => setPendingResourceId(resourceId)}
          vaultUnlocked={vaultUnlocked}
          onOpenVaultSettings={() => void openVaultSettings()}
          onOpenBrowserExtensions={() => setBrowserExtensionManagerOpen(true)}
          onOpenSessions={() => void openSessions()}
          onOpenChangePassword={() => setChangePasswordOpen(true)}
          onSignOut={signOut}
        />

        {message ? <div className="banner">{message}</div> : null}

        {categoryView ? (
          <>
            {categoryView === "keyvault" && session.user.isAdmin && keyVaultViewMode === "archived" ? (
              <ArchivedKeyVaultPage
                filters={filters}
                items={currentArchivedKeyVaultItems}
                sharedUsers={directory.users}
                selectedId={selectedArchivedKeyVaultId}
                loading={busy}
                onFilterChange={setFilters}
                onSelect={setSelectedArchivedKeyVaultId}
                onRestore={(item) => void handleRestoreArchivedResource(item)}
              />
            ) : (
              <div className="workspace-grid">
                <CatalogPage
                  category={categoryView}
                  filters={filters}
                  items={currentItems}
                  selectedId={selectedResourceId}
                  canCreate={canCreateInCategory(categoryView)}
                  createLabel={createLabelForCategory(categoryView)}
                  secondaryActionLabel={
                    categoryView === "keyvault" && session.user.isAdmin
                      ? keyVaultSyncing ? "Syncing..." : "Sync now"
                      : categoryView === "appregistrations" && session.user.isAdmin
                        ? appRegistrationSyncing ? "Syncing..." : "Sync now"
                        : undefined
                  }
                  onFilterChange={setFilters}
                  onSelect={setSelectedResourceId}
                  onLaunch={
                    categoryView === "connections"
                      ? (item) => {
                          void handleLaunch({ id: item.id, type: item.type });
                        }
                      : undefined
                  }
                  onSecondaryAction={
                    categoryView === "keyvault" && session.user.isAdmin
                      ? () => {
                          void handleSyncKeyVault(false);
                        }
                      : categoryView === "appregistrations" && session.user.isAdmin
                        ? () => {
                            void handleSyncAppRegistrations(false);
                          }
                      : undefined
                  }
                  extraActionLabel={categoryView === "keyvault" && keyVaultWrites.canCreate ? "New secret" : undefined}
                  onExtraAction={categoryView === "keyvault" ? () => void keyVaultWrites.openCreate() : undefined}
                  onCreate={() => {
                    // Drop any stale banner text so the modal starts clean; it
                    // mirrors the message state while open.
                    setMessage(undefined);
                    if (categoryView === "keyvault") {
                      void openKeyVaultImport();
                      return;
                    }
                    if (categoryView === "appregistrations") {
                      void openAppRegistrationImport();
                      return;
                    }
                    setFormState({ mode: "create", draftType: defaultTypeForCategory(categoryView) });
                  }}
                />
                <ResourceDetailPage
                  resource={selectedResource}
                  launch={launch}
                  loading={busy}
                  launching={launching}
                  sharedUsers={directory.users}
                  canEdit={Boolean(
                    selectedResource &&
                      // Owners (user or owner team) always manage their own
                      // objects (even without the category edit right). Shared
                      // objects: any visible holder of the edit right may open
                      // the form (non-owners get metadata-only fields).
                      // Personal objects stay owner-only.
                      (ownsResource(selectedResource, session.user) ||
                        (!selectedResource.personal &&
                          session.capabilities.categories[selectedResource.category]?.edit))
                  )}
                  canRemove={Boolean(
                    selectedResource &&
                    (ownsResource(selectedResource, session.user) ||
                      (!selectedResource.personal && session.user.isAdmin))
                  )}
                  canOverrideRevealPolicy={Boolean(
                    selectedResource &&
                      selectedResource.category === "passwords" &&
                      (ownsResource(selectedResource, session.user) ||
                        (!selectedResource.personal && session.user.isAdmin))
                  )}
                  launcherRuntime={launcherRuntime}
                  browserExtensionRuntime={browserExtensionRuntime}
                  passwordOptions={passwordOptions}
                  connectionOverride={connectionOverride}
                  onEdit={() => {
                    setMessage(undefined);
                    setFormState({ mode: "edit" });
                  }}
                  onEditNotifications={() => {
                    if (!selectedResource || selectedResource.type !== "app_registration") {
                      return;
                    }
                    setNotificationPolicyModalState({
                      mode: "resource",
                      resource: selectedResource,
                      useResourceOverride: Boolean(selectedResource.appNotificationPolicyOverride),
                      draft: selectedResource.appNotificationPolicyOverride ?? adminConfig?.appRegistrationNotificationPolicy ?? defaultAppRegistrationNotificationPolicy(),
                      credentialDrafts: (selectedResource.appCredentials ?? [])
                        .filter((item) => item.notificationPolicyOverride)
                        .map((item) => ({
                          keyId: item.keyId,
                          policy: item.notificationPolicyOverride
                        }))
                    });
                  }}
                  onRemove={handleArchive}
                  onPrepareBrowserExtension={handlePrepareBrowserExtensionSession}
                  onOpenBrowserExtensions={() => setBrowserExtensionManagerOpen(true)}
                  onOpenLauncherDownloads={() => setLauncherDownloadsOpen(true)}
                  onReveal={handleReveal}
                  onShowRevealedPassword={(secretValue) => {
                    if (selectedResource) {
                      setReveal({ resourceId: selectedResource.id, secretMode: selectedResource.secret.mode, secretValue });
                    }
                  }}
                  onRevealOverridePassword={handleRevealOverridePassword}
                  onRevealConnectionPassword={
                    selectedResource &&
                    selectedResource.category === "connections" &&
                    selectedResource.secret.mode !== "none" &&
                    selectedResource.secret.mode !== "prompt_on_launch" &&
                    canRevealSelectedConnectionSecret
                      ? handleRevealStoredPassword
                      : undefined
                  }
                  mentionTargets={mentionTargets}
                  onOpenMention={(target) => void handleOpenMention(target)}
                  onLaunch={handleLaunch}
                  onSaveConnectionOverride={handleSaveConnectionOverride}
                  onClearConnectionOverride={handleClearConnectionOverride}
                  onSetKeyVaultValue={
                    selectedResource && keyVaultWrites.canSetValue(selectedResource)
                      ? () => keyVaultWrites.openSetValue(selectedResource)
                      : undefined
                  }
                  onEditKeyVaultVersion={
                    selectedResource && keyVaultWrites.canEditState(selectedResource)
                      ? (version) => keyVaultWrites.openState(selectedResource, version)
                      : undefined
                  }
                  onRevealKeyVaultVersion={
                    selectedResource ? (version) => void keyVaultWrites.revealVersion(selectedResource, version) : undefined
                  }
                />
              </div>
            )}
          </>
        ) : null}

        {view === "generator" && session.capabilities.canViewGenerator ? (
          <GeneratorPage busy={busy} onMessage={setMessage} allowed={session.capabilities.generator} />
        ) : null}

        {view === "activity" && session.capabilities.canViewActivity ? (
          <ActivityPage
            title="My recent activity"
            description="Views, reveals, and launches performed during this development session."
            items={activity}
          />
        ) : null}

        {view === "audit" && session.capabilities.canViewAudit ? (
          <AuditPage
            items={audit}
            total={auditTotal}
            eventTypes={auditEventTypes}
            hasMore={auditHasMore}
            onLoadOlder={() => void loadOlderAudit()}
            onFiltersChange={handleAuditFiltersChange}
          />
        ) : null}

        {view === "admin" && session.capabilities.canViewAdmin ? (
          <div className="admin-layout">
            <div className="admin-nav-strip" role="tablist" aria-label="Administration sections">
              {adminSections.map((section) => (
                <button
                  key={section.id}
                  type="button"
                  className={`admin-nav-button ${adminSection === section.id ? "active" : ""}`}
                  onClick={() => setAdminSection(section.id)}
                >
                  {section.label}
                </button>
              ))}
            </div>

            {adminSection === "users" ? (
              <UserAccessAdminPage
                items={knownUsers}
                selectedId={selectedAdminUserId}
                selectedUser={selectedAdminUser}
                visibleResources={selectedAdminUserResources}
                availableGroups={localGroups}
                availableRights={availableRights}
                currentUserId={currentUser.id}
                loading={busy}
                onSelect={setSelectedAdminUserId}
                onCreate={(input) => handleCreateAdminUser(input)}
                onSave={(input) => void handleSaveAdminUserAccess(input)}
                onDelete={(target) => void handleDeleteAdminUser(target)}
                onResetPassword={(target) => handleResetAdminUserPassword(target)}
                sessions={selectedAdminUserSessions}
                onRevokeSession={(target, item) => void handleRevokeAdminUserSession(target, item)}
                onRevokeAllSessions={(target) => void handleRevokeAllAdminUserSessions(target)}
              />
            ) : null}

            {adminSection === "groups" ? (
              <LocalGroupsAdminPage
                items={localGroups}
                availableRights={availableRights}
                availableUsers={knownUsers}
                loading={busy}
                onSave={(mode, originalName, input) => handleSaveLocalGroup(mode, originalName, input)}
              />
            ) : null}

            {adminSection === "azure" ? (
              <AzureAdminSection
                adminConfig={adminConfig}
                sessionAuthMode={session.authMode}
                isAdmin={session.user.isAdmin}
                busy={busy}
                keyVaultSyncing={keyVaultSyncing}
                notificationAdminForm={notificationAdminForm}
                setNotificationAdminForm={setNotificationAdminForm}
                onEditEntra={() => setAdminModalOpen(true)}
                onSyncKeyVault={() => void handleSyncKeyVault(false)}
                onEditKeyVaultSources={() => setKeyVaultModalState({ mode: "sources" })}
                onSaveAutoSync={() => void handleSaveNotificationAdminConfig()}
              />
            ) : null}

            {adminSection === "connections" ? (
              <ConnectionsAdminSection
                adminConfig={adminConfig}
                rdpSigningEnabled={adminForm.rdpSigningEnabled}
                onRdpSigningEnabledChange={(checked) =>
                  setAdminForm((current) => ({ ...current, rdpSigningEnabled: checked }))
                }
                busy={busy}
                onSave={() => void handleSaveAdminConfig()}
                onGenerateTestCertificate={() => void handleGenerateRDPSigningTestCertificate()}
                onReplaceCertificate={() => void handleReplaceRDPSigningCertificate()}
              />
            ) : null}

            {adminSection === "notifications" ? (
              <NotificationsAdminSection
                form={notificationAdminForm}
                setForm={setNotificationAdminForm}
                emailConfigured={Boolean(adminConfig?.notificationEmailConfigured)}
                emailPasswordSet={Boolean(adminConfig?.notificationEmailPasswordSet)}
                busy={busy}
                deliveries={notificationDeliveries}
                onSaveSettings={() => void handleSaveNotificationAdminConfig()}
                onRefreshLog={() => void handleRefreshNotificationDeliveries()}
              />
            ) : null}

            {adminSection === "model" ? (
              <section className="panel">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">Workspace model</p>
                    <h2>Object handling</h2>
                  </div>
                </div>
                <p className="section-copy">
                  Connections and Passwords are created from their category pages. Key Vault and App registrations are linked/imported source records with local ownership, visibility, and notes overlays.
                </p>
              </section>
            ) : null}

            {adminSection === "diagnostics" ? <DiagnosticsAdminSection user={currentUser} /> : null}
          </div>
        ) : null}

        {formState.mode !== "closed" ? (
          <ResourceFormModal
            mode={formState.mode}
            headingName={
              formState.mode === "create"
                ? "Category-managed object flow"
                : selectedResource?.name ?? "Edit selected object"
            }
            resource={formState.mode === "edit" ? selectedResource : undefined}
            initialType={formState.mode === "create" ? formState.draftType : undefined}
            availableGroups={directory.groups}
            availableUsers={directory.users}
            availableOwners={knownUsers}
            defaultPersonalPassword={!session.user.isAdmin}
            canAssignOwner={session.user.isAdmin}
            sharedMetadataOnly={
              formState.mode === "edit" &&
              !session.user.isAdmin &&
              Boolean(
                selectedResource &&
                  !selectedResource.personal &&
                  !ownsResource(selectedResource, session.user)
              )
            }
            message={message}
            loading={busy}
            canGeneratePassword={session.capabilities.generator.passwords}
            onSubmit={formState.mode === "create" ? handleCreate : handleUpdate}
            onRevealStoredPassword={
              formState.mode === "edit" &&
              selectedResource &&
              ((selectedResource.category === "passwords" &&
                ((!selectedResource.personal && session.user.isAdmin) ||
                  ownsResource(selectedResource, session.user))) ||
                (selectedResource.category === "connections" && canRevealSelectedConnectionSecret))
                ? handleRevealStoredPassword
                : undefined
            }
            onArchive={
              formState.mode === "edit" &&
              selectedResource &&
              ((!selectedResource.personal && session.user.isAdmin) ||
                ownsResource(selectedResource, session.user))
                ? handleArchive
                : undefined
            }
            onClose={() => setFormState(closedFormState)}
          />
        ) : null}

        {changePasswordOpen ? (
          <ChangePasswordModal busy={busy} onSave={changePassword} onClose={() => setChangePasswordOpen(false)} />
        ) : null}

        {sessionList ? (
          <SessionsModal
            sessions={sessionList}
            message={message}
            busy={busy}
            onRevoke={revokeSession}
            onRevokeOthers={revokeOtherSessions}
            onClose={closeSessions}
          />
        ) : null}

        {vaultSettings ? (
          <VaultSettingsModal
            status={vaultSettings}
            passkeyCapable={passkeyCapable}
            message={message}
            busy={busy}
            onUnlock={() => void unlockFromSettings()}
            onLock={lockVault}
            onAddPassphrase={addVaultPassphrase}
            onAddPasskey={addVaultPasskey}
            onRemoveMethod={removeVaultMethod}
            onRenamePasskey={renameVaultPasskey}
            onClose={closeVaultSettings}
          />
        ) : null}

        {vaultPrompt ? (
          <VaultUnlockModal
            hasVault={vaultPrompt.status.hasVault}
            passkeyCapable={passkeyCapable}
            hasPasskey={vaultPrompt.status.passkeys.length > 0}
            busy={busy}
            message={message}
            onPasskey={submitVaultPasskey}
            onPassphrase={submitVaultPassphrase}
            onCancel={() => setVaultPrompt(null)}
          />
        ) : null}

        {adminModalOpen ? (
          <AdminConfigModal
            form={adminForm}
            setForm={setAdminForm}
            clientSecretSet={Boolean(adminConfig?.entraClientSecretSet)}
            busy={busy}
            onSave={() => void handleSaveAdminConfig()}
            onClose={() => setAdminModalOpen(false)}
          />
        ) : null}

        {keyVaultModalState.mode === "sources" ? (
          <KeyVaultSourcesModal
            sources={adminForm.keyVaultSources}
            setSources={(updater) =>
              setAdminForm((current) => ({ ...current, keyVaultSources: updater(current.keyVaultSources) }))
            }
            knownUsers={knownUsers}
            localGroups={localGroups}
            busy={busy}
            onSave={() => void handleSaveKeyVaultSources()}
            onClose={() => setKeyVaultModalState(closedKeyVaultModalState)}
          />
        ) : null}

        {keyVaultModalState.mode === "import" ? (
          <KeyVaultImportModal
            discoveries={keyVaultDiscoveries}
            form={keyVaultImportForm}
            setForm={setKeyVaultImportForm}
            importedSecretKeys={importedKeyVaultSecrets}
            archivedSecretReasons={archivedKeyVaultReasons}
            knownUsers={knownUsers}
            localGroups={localGroups}
            message={message}
            busy={busy}
            onRefresh={() => {
              if (session) {
                void loadKeyVaultDiscoveries();
              }
            }}
            onImport={() => void handleImportKeyVaultSecret()}
            onClose={() => setKeyVaultModalState(closedKeyVaultModalState)}
          />
        ) : null}

        {keyVaultWrites.modalState.mode === "create" ? (
          <KeyVaultCreateSecretModal
            sources={keyVaultWrites.writableSources}
            groups={directory.groups}
            generatorCapabilities={session.capabilities.generator}
            message={message}
            busy={busy}
            onSubmit={(input) => void keyVaultWrites.createSecret(input)}
            onClose={keyVaultWrites.closeModal}
          />
        ) : null}

        {keyVaultWrites.modalState.mode === "value" ? (
          <KeyVaultSetValueModal
            resource={keyVaultWrites.modalState.resource}
            generatorCapabilities={session.capabilities.generator}
            message={message}
            busy={busy}
            onSubmit={(input) => {
              if (keyVaultWrites.modalState.mode === "value") {
                void keyVaultWrites.setValue(keyVaultWrites.modalState.resource, input);
              }
            }}
            onClose={keyVaultWrites.closeModal}
          />
        ) : null}

        {keyVaultWrites.modalState.mode === "state" ? (
          <KeyVaultStateModal
            resource={keyVaultWrites.modalState.resource}
            version={keyVaultWrites.modalState.version}
            message={message}
            busy={busy}
            onSubmit={(input) => {
              if (keyVaultWrites.modalState.mode === "state") {
                void keyVaultWrites.updateState(keyVaultWrites.modalState.resource, keyVaultWrites.modalState.version.version, input);
              }
            }}
            onClose={keyVaultWrites.closeModal}
          />
        ) : null}

        {appRegistrationModalState.mode === "import" ? (
          <AppRegistrationImportModal
            discoveries={appRegistrationDiscoveries}
            form={appRegistrationImportForm}
            setForm={setAppRegistrationImportForm}
            knownUsers={knownUsers}
            localGroups={localGroups}
            importedAppIds={importedAppRegistrationIds}
            tenantLabel={adminConfig?.entraTenantId || "Configured tenant"}
            authorityLabel={adminConfig?.entraAuthority || "Microsoft Graph"}
            message={message}
            busy={busy}
            onRefresh={() => {
              if (session) {
                void loadAppRegistrationDiscoveries();
              }
            }}
            onImport={() => void handleImportAppRegistrations()}
            onClose={() => setAppRegistrationModalState(closedAppRegistrationModalState)}
          />
        ) : null}

        {notificationPolicyModalState.mode === "resource" ? (
          <NotificationPolicyModal
            state={notificationPolicyModalState}
            setState={setNotificationPolicyModalState}
            busy={busy}
            onSave={() => void handleSaveNotificationPolicyOverride()}
            onClose={() => setNotificationPolicyModalState({ mode: "closed" })}
          />
        ) : null}

        {launcherDownloadsOpen && launcherRuntime ? (
          <LauncherDownloadsModal runtime={launcherRuntime} onClose={() => setLauncherDownloadsOpen(false)} />
        ) : null}

        {openMention ? (
          <MentionObjectModal
            target={openMention}
            busy={busy}
            onReveal={handleRevealMentionedObject}
            onClose={() => setOpenMention(null)}
          />
        ) : null}

        {mentionReveal ? (
          <RevealSecretModal
            title={mentionReveal.title}
            secretValue={mentionReveal.value}
            copyMessage={mentionRevealCopyMessage}
            onClose={() => {
              setMentionReveal(null);
              setMentionRevealCopyMessage(undefined);
            }}
            onCopy={() => void handleCopyMentionReveal()}
          />
        ) : null}

        {browserExtensionManagerOpen && browserExtensionRuntime ? (
          <BrowserExtensionManagerModal
            visiblePackages={visibleBrowserPackages}
            currentPackage={currentBrowserPackage}
            busy={busy}
            canSuggestPasswords={session.capabilities.generator.passwords}
            onMessage={setMessage}
            onClose={() => setBrowserExtensionManagerOpen(false)}
            onConnect={() => void handlePrepareBrowserExtensionSession()}
          />
        ) : null}

        {browserExtensionConnectState ? (
          <BrowserExtensionConnectModal
            connectState={browserExtensionConnectState}
            hasRuntime={Boolean(browserExtensionRuntime)}
            onClose={() => setBrowserExtensionConnectState(null)}
            onOpenManager={() => setBrowserExtensionManagerOpen(true)}
            onRetry={() => void handlePrepareBrowserExtensionSession()}
          />
        ) : null}

        {reveal?.secretValue ? (
          <RevealSecretModal
            title={selectedResource?.name ?? "Revealed secret"}
            secretValue={reveal.secretValue}
            copyMessage={revealCopyMessage}
            onClose={() => setReveal(null)}
            onCopy={() => void handleCopyRevealSecret()}
          />
        ) : null}
      </main>
    </div>
  );
}
