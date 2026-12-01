package resources

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/auth"
)

// A connection or password can hold its secret as an external reference: the
// address of a Key Vault secret that reveal and launch fetch live. The fetch
// runs with the deployment's own identity and only checks that the address
// lies in a configured vault, so whoever chooses the reference chooses which
// secret gets read. Left open, anyone who may create a password could point
// one at any secret in those vaults and reveal it as its owner.
//
// The rule: an administrator may reference anything; everyone else may only
// reference a Key Vault object that is in the catalog and that they may
// reveal there. A reference that was already on the object before the edit is
// left alone, so existing objects keep working whoever set them up.

// checkExternalReference applies that rule to a create (existing == nil) or
// an update.
func (s *Service) checkExternalReference(ctx context.Context, user auth.User, input CreateResourceInput, existing *Resource) error {
	if user.IsAdmin || input.SecretMode != SecretModeExternal {
		return nil
	}
	// Managed objects get their reference from the import and sync paths; the
	// edit form cannot change it (see preserveManagedFields).
	if input.Type == TypeKeyVaultSecret || input.Type == TypeAppRegistration {
		return nil
	}

	var catalog []Resource
	loaded := false
	for _, raw := range []string{input.SecretReference, input.LinkedSecretRef} {
		reference := normalizeKeyVaultReference(raw)
		if !looksLikeSecretAddress(reference) {
			// Free text ("see the team wiki") reads nothing: reveal only ever
			// fetches addresses inside a configured vault.
			continue
		}
		if existing != nil && (sameReference(reference, existing.Secret.Reference) || sameReference(reference, existing.LinkedSecretRef)) {
			continue
		}
		if !loaded {
			items, err := s.repo.ListManagedKeyVault(ctx)
			if err != nil {
				return err
			}
			catalog, loaded = items, true
		}
		if !mayRevealReferencedSecret(user, catalog, reference) {
			return fmt.Errorf("%w: an external reference must point to a Key Vault object in the catalog that you are allowed to reveal — ask an administrator to add or share it", ErrInvalidInput)
		}
	}
	return nil
}

// looksLikeSecretAddress reports whether a reference is an absolute URL, the
// only form a Key Vault fetch can act on.
func looksLikeSecretAddress(reference string) bool {
	parsed, err := url.Parse(reference)
	return err == nil && parsed.Host != "" && (strings.EqualFold(parsed.Scheme, "https") || strings.EqualFold(parsed.Scheme, "http"))
}

func sameReference(a string, b string) bool {
	return strings.EqualFold(normalizeKeyVaultReference(a), normalizeKeyVaultReference(b))
}

// mayRevealReferencedSecret reports whether reference names a secret behind a
// catalog object the user may reveal. A reference to one version of that
// secret, or to the secret without a version, counts as the same secret.
func mayRevealReferencedSecret(user auth.User, catalog []Resource, reference string) bool {
	for _, item := range catalog {
		cataloged := keyVaultReference(item)
		if cataloged == "" || !referencesSameSecret(reference, cataloged) {
			continue
		}
		if canRevealResource(user, item) && secretUsageAllowed(item) {
			return true
		}
	}
	return false
}

func referencesSameSecret(reference string, cataloged string) bool {
	reference, cataloged = strings.ToLower(reference), strings.ToLower(cataloged)
	return reference == cataloged ||
		strings.HasPrefix(reference, cataloged+"/") ||
		strings.HasPrefix(cataloged, reference+"/")
}
