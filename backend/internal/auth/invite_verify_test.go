package auth

// Verification of who an invite or reset link is issued for, against a
// throwaway database. Runs only when VERIFY_DATABASE_URL is set.

import (
	"context"
	"errors"
	"testing"
)

func TestInviteLinkOnlyForAccountsWithoutAPassword(t *testing.T) {
	repo, pool := lockoutTestRepo(t, "invite-active") // a local account with a password
	ctx := context.Background()
	service := &Service{repo: repo}
	admin := User{ID: "invite-admin", IsAdmin: true}

	seed := func(id, username, passwordHash string) {
		t.Helper()
		if _, err := pool.Exec(ctx, `
			insert into app_users (id, username, display_name, email, password_hash)
			values ($1, $2, $1, '', $3)
			on conflict (id) do update set username = excluded.username, password_hash = excluded.password_hash
		`, id, username, passwordHash); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
		if _, err := pool.Exec(ctx, `delete from user_vaults where user_id = $1`, id); err != nil {
			t.Fatalf("reset vault of %s: %v", id, err)
		}
	}
	seed("invite-admin", "invite-admin", invitePendingPasswordHash)
	seed("invite-pending", "invite-pending", invitePendingPasswordHash)
	seed("invite-sso", externalUsernamePrefix+"invite-sso", externalPasswordPlaceholder)

	// An account in use: a link would let its holder sign in as that person.
	if _, err := service.IssueUserInvite(ctx, admin, "invite-active", InvitePurposeInvite); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invite for an account with a password: got %v, want invalid input", err)
	}
	if _, err := service.IssueUserInvite(ctx, admin, "invite-sso", InvitePurposeInvite); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invite for a Microsoft account: got %v, want invalid input", err)
	}

	// An account still waiting for its first password: re-issuing is fine.
	invite, err := service.IssueUserInvite(ctx, admin, "invite-pending", InvitePurposeInvite)
	if err != nil || invite.Token == "" {
		t.Fatalf("invite for a pending account: token=%q err=%v", invite.Token, err)
	}

	// A forced reset of a local account still ends with a link.
	reset, err := service.ResetUserPassword(ctx, admin, "invite-active")
	if err != nil || reset.Token == "" {
		t.Fatalf("reset of a local account: token=%q err=%v", reset.Token, err)
	}
	if _, err := repo.Authenticate(fromAddress("203.0.113.9"), "invite-active", lockoutTestPassword); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("the old password must stop working after a reset, got %v", err)
	}

	// A forced reset of a Microsoft account wipes the vault and gives no link.
	if _, err := repo.SetupVaultWithPassphrase(ctx, "invite-sso", "a vault passphrase"); err != nil {
		t.Fatalf("set up vault: %v", err)
	}
	reset, err = service.ResetUserPassword(ctx, admin, "invite-sso")
	if err != nil {
		t.Fatalf("reset of a Microsoft account: %v", err)
	}
	if reset.Token != "" {
		t.Fatalf("reset of a Microsoft account produced a sign-in link")
	}
	var vaults, invites int
	if err := pool.QueryRow(ctx, `select count(*) from user_vaults where user_id = 'invite-sso'`).Scan(&vaults); err != nil || vaults != 0 {
		t.Fatalf("vault after reset: %d (%v)", vaults, err)
	}
	if err := pool.QueryRow(ctx, `select count(*) from user_invites where user_id = 'invite-sso'`).Scan(&invites); err != nil || invites != 0 {
		t.Fatalf("invite rows for a Microsoft account after reset: %d (%v)", invites, err)
	}
}
