package resources

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/auth"
)

func normalizeInput(input CreateResourceInput) CreateResourceInput {
	input.Name = strings.TrimSpace(input.Name)
	input.Description = strings.TrimSpace(input.Description)
	input.Owner = strings.TrimSpace(input.Owner)
	input.OwnerUserID = strings.TrimSpace(input.OwnerUserID)
	input.OwnerTeam = strings.TrimSpace(input.OwnerTeam)
	input.Environment = strings.TrimSpace(input.Environment)
	input.Status = strings.TrimSpace(input.Status)
	input.FolderPath = normalizeFolderPath(input.FolderPath)
	input.LaunchMode = strings.TrimSpace(input.LaunchMode)
	input.SourceObjectID = strings.TrimSpace(input.SourceObjectID)
	input.Notes = strings.TrimSpace(input.Notes)
	input.TargetHost = strings.TrimSpace(input.TargetHost)
	input.TargetURL = strings.TrimSpace(input.TargetURL)
	input.TargetSystem = strings.TrimSpace(input.TargetSystem)
	input.Username = strings.TrimSpace(input.Username)
	input.ConnectionDomain = strings.TrimSpace(input.ConnectionDomain)
	input.ConnectionWindowMode = strings.TrimSpace(input.ConnectionWindowMode)
	input.ConnectionScreenMode = strings.TrimSpace(input.ConnectionScreenMode)
	input.ConnectionMacAddress = strings.TrimSpace(input.ConnectionMacAddress)
	input.ConnectionGatewayHost = strings.TrimSpace(input.ConnectionGatewayHost)
	input.VaultName = strings.TrimSpace(input.VaultName)
	input.ObjectName = strings.TrimSpace(input.ObjectName)
	input.ObjectType = strings.TrimSpace(input.ObjectType)
	input.ObjectVersion = strings.TrimSpace(input.ObjectVersion)
	input.ContentType = strings.TrimSpace(input.ContentType)
	input.Provider = strings.TrimSpace(input.Provider)
	input.ApplicationID = strings.TrimSpace(input.ApplicationID)
	input.TenantID = strings.TrimSpace(input.TenantID)
	input.ClientID = strings.TrimSpace(input.ClientID)
	input.CredentialType = strings.TrimSpace(input.CredentialType)
	input.DisplayNameExternal = strings.TrimSpace(input.DisplayNameExternal)
	input.LinkedSecretRef = strings.TrimSpace(input.LinkedSecretRef)
	input.SecretValue = strings.TrimSpace(input.SecretValue)
	input.SecretReference = strings.TrimSpace(input.SecretReference)

	if input.Status == "" {
		input.Status = "active"
	}

	if input.SourceKind == "" {
		switch input.Type {
		case TypeKeyVaultSecret:
			input.SourceKind = SourceKindAzureKeyVault
		case TypeAppRegistration:
			input.SourceKind = SourceKindEntraAppRegistration
		default:
			input.SourceKind = SourceKindManual
		}
	}
	if input.LaunchMode == "" && (input.Type == TypeSSH || input.Type == TypeRDP) {
		input.LaunchMode = "native_launcher"
	}
	if input.Type == TypeWebPortal {
		input.TargetURL = normalizePortalURLString(input.TargetURL)
	}
	if input.Type == TypeRDP {
		input.ConnectionWindowMode = "launcher_default"
		input.ConnectionScreenMode = "launcher_default"
		input.ConnectionUseMultipleMonitors = false
		input.ConnectionShowConnectionBar = true
	}

	input.AllowedGroups = normalizeValues(input.AllowedGroups)
	input.AllowedUsers = normalizeValues(input.AllowedUsers)
	if input.Personal {
		input.AllowedGroups = []string{}
		input.AllowedUsers = []string{}
	}
	// Launching a saved password is meaningless and must not linger in storage
	// where a future check could pick it up.
	if input.Type == TypeSharedSecret {
		input.LaunchAllowed = false
	}
	// Copy and reveal are ONE permission (maintainer ruling 2026-08-11), so the
	// two columns are written in step and no object can end up half-allowed.
	// Both are kept rather than collapsed to one column so no schema migration
	// is needed and rows written before the ruling still read correctly.
	usage := input.RevealAllowed || input.CopyAllowed
	// Nothing to copy or reveal when nothing is stored: passwordless portals
	// (SSO / emailed code) have no secret at all.
	if input.Type == TypeWebPortal && input.SecretMode == SecretModeNone {
		usage = false
	}
	input.RevealAllowed = usage
	input.CopyAllowed = usage
	return input
}

func normalizeFolderPath(value string) string {
	value = strings.ReplaceAll(strings.TrimSpace(value), "\\", "/")
	parts := strings.Split(value, "/")
	normalized := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		normalized = append(normalized, part)
	}
	return strings.Join(normalized, "/")
}

func folderDepth(value string) int {
	if strings.TrimSpace(value) == "" {
		return 0
	}
	return len(strings.Split(value, "/"))
}

func normalizeValues(values []string) []string {
	normalized := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		normalized = append(normalized, value)
	}
	return normalized
}

func validateInput(input CreateResourceInput) error {
	if input.Name == "" || input.Owner == "" {
		return fmt.Errorf("%w: name and owner are required", ErrInvalidInput)
	}
	if folderDepth(input.FolderPath) > 2 {
		return fmt.Errorf("%w: folder path supports only root/subfolder", ErrInvalidInput)
	}
	if input.Personal {
		if CategoryForType(input.Type) != "passwords" {
			return fmt.Errorf("%w: only password objects can be personal", ErrInvalidInput)
		}
		if input.SourceKind != "" && input.SourceKind != SourceKindManual {
			return fmt.Errorf("%w: personal password objects must be manual", ErrInvalidInput)
		}
		if input.Username == "" {
			return fmt.Errorf("%w: personal password objects require a username", ErrInvalidInput)
		}
	}

	switch input.Type {
	case TypeSSH, TypeRDP:
		if input.TargetHost == "" {
			return fmt.Errorf("%w: connections require a target host", ErrInvalidInput)
		}
		// These fields end up in command lines and .rdp profiles on the
		// machine of whoever connects. The launcher checks them again; here a
		// bad value is refused when it is saved.
		if !validConnectionHost(input.TargetHost) {
			return fmt.Errorf("%w: the target host is not a host name or address (letters, digits and . - _ : [ ] @ only, not starting with a dash)", ErrInvalidInput)
		}
		if input.ConnectionGatewayHost != "" && !validConnectionHost(input.ConnectionGatewayHost) {
			return fmt.Errorf("%w: the gateway is not a host name or address (letters, digits and . - _ : [ ] @ only, not starting with a dash)", ErrInvalidInput)
		}
		if input.TargetPort != nil && (*input.TargetPort < 1 || *input.TargetPort > 65535) {
			return fmt.Errorf("%w: the port must be between 1 and 65535", ErrInvalidInput)
		}
		if !validConnectionAccountName(input.Username) {
			return fmt.Errorf("%w: the user name must not start with a dash or contain line breaks", ErrInvalidInput)
		}
		if !validConnectionAccountName(input.ConnectionDomain) {
			return fmt.Errorf("%w: the domain must not start with a dash or contain line breaks", ErrInvalidInput)
		}
	case TypeWebPortal:
		target, ok := normalizePortalURL(input.TargetURL)
		if !ok {
			return fmt.Errorf("%w: password entries with portal access require a target URL", ErrInvalidInput)
		}
		// The address is opened in the user's browser on Launch; anything but
		// a web address (javascript:, file:, a custom protocol handler) has
		// no place there.
		if target.Scheme != "http" && target.Scheme != "https" {
			return fmt.Errorf("%w: the portal address must start with http:// or https://", ErrInvalidInput)
		}
	case TypeSharedSecret:
		// Saved passwords can exist without a specific target system so they can be reused
		// as personal or shared connection overrides.
	case TypeKeyVaultSecret:
		if input.VaultName == "" || input.ObjectName == "" {
			return fmt.Errorf("%w: key vault entries require vault and object names", ErrInvalidInput)
		}
		if input.ObjectType == "" {
			input.ObjectType = "secret"
		}
	case TypeAppRegistration:
		if input.Provider == "" || input.ApplicationID == "" {
			return fmt.Errorf("%w: app registrations require provider and application id", ErrInvalidInput)
		}
	default:
		return fmt.Errorf("%w: unsupported resource type", ErrInvalidInput)
	}

	if input.SecretMode == "" {
		return fmt.Errorf("%w: secret mode is required", ErrInvalidInput)
	}
	if input.SecretMode == SecretModePrompt && input.Type != TypeSSH && input.Type != TypeRDP {
		return fmt.Errorf("%w: prompt-on-launch secret mode is only valid for connections", ErrInvalidInput)
	}
	if input.SecretMode == SecretModeInline &&
		(input.Type == TypeSharedSecret || input.Type == TypeWebPortal) &&
		input.SecretValue == "" {
		return fmt.Errorf("%w: inline passwords require a secret value", ErrInvalidInput)
	}
	if input.SecretMode == SecretModeExternal && input.SecretReference == "" && input.LinkedSecretRef == "" && input.Type != TypeAppRegistration {
		return fmt.Errorf("%w: external-reference objects require a secret reference", ErrInvalidInput)
	}
	if input.SecretMode == SecretModePrompt && input.SecretValue != "" {
		return fmt.Errorf("%w: prompt-on-launch resources cannot store a secret value", ErrInvalidInput)
	}
	if input.SecretMode == SecretModeNone {
		if input.Type != TypeWebPortal {
			return fmt.Errorf("%w: passwordless mode is only valid for web portal logins", ErrInvalidInput)
		}
		if input.SecretValue != "" {
			return fmt.Errorf("%w: passwordless entries cannot store a secret value", ErrInvalidInput)
		}
	}

	return nil
}

func preserveManagedFields(existing Resource, input UpdateResourceInput, user auth.User) UpdateResourceInput {
	if strings.TrimSpace(input.OwnerUserID) == "" {
		input.OwnerUserID = existing.OwnerUserID
	}
	if existing.Type == TypeKeyVaultSecret && existing.SourceKind == SourceKindAzureKeyVault {
		input.Type = existing.Type
		input.SourceKind = existing.SourceKind
		input.SourceObjectID = existing.SourceObjectID
		input.LastSyncedAt = existing.LastSyncedAt
		input.VaultName = existing.VaultName
		input.ObjectName = existing.ObjectName
		input.ObjectType = existing.ObjectType
		input.ObjectVersion = existing.ObjectVersion
		input.ContentType = existing.ContentType
		// Status (enabled), expiry and active-from mirror Azure. The generic
		// edit form must not change them locally — the next sync would
		// overwrite the change. They move only through the Azure write path.
		input.Status = existing.Status
		input.ExpiresAt = existing.ExpiresAt
		input.NotBefore = existing.NotBefore
		input.LinkedSecretRef = existing.LinkedSecretRef
		input.SecretMode = existing.Secret.Mode
		input.SecretReference = existing.Secret.Reference
		input.SecretValue = ""
	}
	if existing.Type == TypeAppRegistration && existing.SourceKind == SourceKindEntraAppRegistration {
		input.Name = existing.Name
		input.Type = existing.Type
		input.Status = existing.Status
		input.SourceKind = existing.SourceKind
		input.SourceObjectID = existing.SourceObjectID
		input.LastSyncedAt = existing.LastSyncedAt
		input.Provider = existing.Provider
		input.ApplicationID = existing.ApplicationID
		input.TenantID = existing.TenantID
		input.ClientID = existing.ClientID
		input.CredentialType = existing.CredentialType
		input.CredentialExpiresAt = existing.CredentialExpiresAt
		input.DisplayNameExternal = existing.DisplayNameExternal
		input.LaunchAllowed = existing.LaunchAllowed
		input.RevealAllowed = existing.RevealAllowed
		input.CopyAllowed = existing.CopyAllowed
		input.SecretMode = existing.Secret.Mode
		input.SecretReference = existing.Secret.Reference
		input.SecretValue = ""
	}
	if existing.Personal && input.Personal {
		input.Owner = existing.Owner
		input.OwnerUserID = existing.OwnerUserID
		input.AllowedGroups = []string{}
		input.AllowedUsers = []string{}
	}
	return input
}

func preserveExistingSecret(existing Resource, input UpdateResourceInput) UpdateResourceInput {
	if input.SecretMode == SecretModeInline && strings.TrimSpace(input.SecretValue) == "" {
		input.SecretValue = existing.Secret.Value
	}
	if input.SecretMode == SecretModeExternal && strings.TrimSpace(input.SecretReference) == "" {
		input.SecretReference = existing.Secret.Reference
	}
	return input
}

func resourceToUpdateInput(resource Resource) UpdateResourceInput {
	return UpdateResourceInput{
		Name:                          resource.Name,
		Type:                          resource.Type,
		Personal:                      resource.Personal,
		Description:                   resource.Description,
		Owner:                         resource.Owner,
		OwnerUserID:                   resource.OwnerUserID,
		OwnerTeam:                     resource.OwnerTeam,
		Environment:                   resource.Environment,
		Status:                        resource.Status,
		FolderPath:                    resource.FolderPath,
		LaunchMode:                    resource.LaunchMode,
		SourceKind:                    resource.SourceKind,
		SourceObjectID:                resource.SourceObjectID,
		LastSyncedAt:                  resource.LastSyncedAt,
		Notes:                         resource.Notes,
		TargetHost:                    resource.TargetHost,
		TargetPort:                    resource.TargetPort,
		TargetURL:                     resource.TargetURL,
		TargetSystem:                  resource.TargetSystem,
		Username:                      resource.Username,
		ConnectionDomain:              resource.ConnectionDomain,
		ConnectionAdminSession:        resource.ConnectionAdminSession,
		ConnectionAutomaticLogon:      resource.ConnectionAutomaticLogon,
		ConnectionWindowMode:          resource.ConnectionWindowMode,
		ConnectionUseMultipleMonitors: resource.ConnectionUseMultipleMonitors,
		ConnectionShowConnectionBar:   resource.ConnectionShowConnectionBar,
		ConnectionScreenMode:          resource.ConnectionScreenMode,
		ConnectionMacAddress:          resource.ConnectionMacAddress,
		ConnectionGatewayHost:         resource.ConnectionGatewayHost,
		VaultName:                     resource.VaultName,
		ObjectName:                    resource.ObjectName,
		ObjectType:                    resource.ObjectType,
		ObjectVersion:                 resource.ObjectVersion,
		ContentType:                   resource.ContentType,
		ExpiresAt:                     resource.ExpiresAt,
		NotBefore:                     resource.NotBefore,
		Provider:                      resource.Provider,
		ApplicationID:                 resource.ApplicationID,
		TenantID:                      resource.TenantID,
		ClientID:                      resource.ClientID,
		CredentialType:                resource.CredentialType,
		CredentialExpiresAt:           resource.CredentialExpiresAt,
		DisplayNameExternal:           resource.DisplayNameExternal,
		LinkedSecretRef:               resource.LinkedSecretRef,
		LaunchAllowed:                 resource.LaunchAllowed,
		RevealAllowed:                 resource.RevealAllowed,
		CopyAllowed:                   resource.CopyAllowed,
		AllowedGroups:                 append([]string{}, resource.AllowedGroups...),
		AllowedUsers:                  append([]string{}, resource.AllowedUsers...),
		SecretMode:                    resource.Secret.Mode,
		SecretReference:               resource.Secret.Reference,
	}
}

// validConnectionHost accepts DNS names, IPv4 and IPv6 literals, and the
// user@host form some stored SSH targets use: letters and digits of any
// script plus . - _ : [ ] @, not starting with a dash. The launcher applies
// the same rule before it uses the value.
func validConnectionHost(value string) bool {
	if value == "" || strings.HasPrefix(value, "-") {
		return false
	}
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			continue
		}
		if !strings.ContainsRune(".-_:[]@", r) {
			return false
		}
	}
	return true
}

// validConnectionAccountName covers user and domain names: free text (Windows
// accounts may contain spaces), but no line breaks or other control
// characters, which would add lines to an .rdp profile, and no leading dash,
// which a command line would read as an option.
func validConnectionAccountName(value string) bool {
	if strings.HasPrefix(value, "-") {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// rejectStoredFormSecret refuses a secret value that already looks like one of
// the storage formats. The encrypt path leaves such a value untouched (that is
// what keeps a preserved secret from being encrypted twice), so a value typed
// by a client in that form would be stored as it is and decrypted on reveal —
// anyone holding a ciphertext copied from the database could have the
// application decrypt it for them. Only the server puts stored values back
// into an update; a client never has one to send.
func rejectStoredFormSecret(value string) error {
	if IsEncryptedForStorage(value) {
		return fmt.Errorf("%w: a secret cannot start with %q or %q", ErrInvalidInput, envelopePrefix, legacySecretPrefix)
	}
	return nil
}
