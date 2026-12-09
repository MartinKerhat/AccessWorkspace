package auth

// What deleting a user leaves behind, checked against a throwaway database.
// Runs only when VERIFY_DATABASE_URL is set (same pattern as the other verify
// tests).

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/db"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDeleteUserCleansUpEndToEnd(t *testing.T) {
	dsn := os.Getenv("VERIFY_DATABASE_URL")
	if dsn == "" {
		t.Skip("VERIFY_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	// Closed by Cleanup, not defer: the row cleanup registered below runs
	// after the test function returns and still needs the pool.
	t.Cleanup(pool.Close)
	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	const (
		leaver = "del-leaver"
		admin  = "del-admin"
		other  = "del-other"
		third  = "del-third"
	)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	cleanup := func() {
		_, _ = pool.Exec(ctx, `delete from resources where id like 'del-res-%'`)
		_, _ = pool.Exec(ctx, `delete from app_users where id like 'del-%'`)
		_, _ = pool.Exec(ctx, `delete from local_groups where name = 'del-group'`)
	}
	cleanup()
	t.Cleanup(cleanup)

	for _, id := range []string{leaver, admin, other, third} {
		exec(`insert into app_users (id, username, display_name, email, password_hash, is_admin)
		      values ($1, $1, $1, $1 || '@example.com', 'x', $2)`, id, id == admin)
	}
	exec(`insert into user_vaults (user_id, public_key) values ($1, 'pub')`, leaver)
	exec(`insert into user_vault_unlocks (user_id, method, wrapped_private_key) values ($1, 'password', 'wrapped')`, leaver)
	exec(`insert into local_groups (name, assigned_user_ids) values ('del-group', $1)`, []string{leaver, other})

	resource := func(id string, personal bool, ownerID string, ownerName string, groups []string, users []string) {
		t.Helper()
		exec(`insert into resources (id, name, type, personal, owner_user_id, owner, allowed_groups, allowed_users)
		      values ($1, $1, 'password', $2, $3, $4, $5, $6)`, id, personal, ownerID, ownerName, groups, users)
	}
	none := []string{}
	resource("del-res-personal", true, leaver, leaver, none, none)
	exec(`insert into resource_secrets (resource_id, secret_mode, secret_value) values ('del-res-personal', 'inline', 'enc:v2:personal:owner:AA==:AA==')`)
	resource("del-res-other-personal", true, other, other, none, none)
	resource("del-res-shared-own", false, leaver, leaver, none, none)
	resource("del-res-shared-by-name", false, "", leaver, none, none)
	resource("del-res-shared-with-two", false, other, other, none, []string{leaver, third})
	resource("del-res-shared-with-leaver-only", false, other, other, none, []string{leaver})
	resource("del-res-shared-with-leaver-and-group", false, other, other, []string{"del-group"}, []string{leaver})
	resource("del-res-own-shared-with-leaver-only", false, leaver, leaver, none, []string{leaver})
	resource("del-res-nameless-owner", false, "", "someone else", none, []string{leaver})
	resource("del-res-open", false, other, other, none, none)

	repo := NewRepository(pool)
	service := NewService(repo, ModeDev, "")
	result, err := service.DeleteUser(ctx, User{ID: admin, Name: admin, IsAdmin: true}, leaver)
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	if result.PersonalResourcesDeleted != 1 {
		t.Errorf("personal resources deleted = %d, want 1", result.PersonalResourcesDeleted)
	}
	if result.SharedResourcesReassigned != 3 {
		t.Errorf("shared resources reassigned = %d, want 3", result.SharedResourcesReassigned)
	}

	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return n
	}
	// The account, its personal objects with their secrets, and its vault are gone.
	for name, n := range map[string]int{
		"account":         count(`select count(*) from app_users where id = $1`, leaver),
		"personal object": count(`select count(*) from resources where id = 'del-res-personal'`),
		"personal secret": count(`select count(*) from resource_secrets where resource_id = 'del-res-personal'`),
		"vault":           count(`select count(*) from user_vaults where user_id = $1`, leaver),
		"vault unlocks":   count(`select count(*) from user_vault_unlocks where user_id = $1`, leaver),
		"group seat":      count(`select count(*) from local_groups where $1 = any(assigned_user_ids)`, leaver),
		"sharing entries": count(`select count(*) from resources where $1 = any(allowed_users)`, leaver),
	} {
		if n != 0 {
			t.Errorf("%s: %d left after the deletion", name, n)
		}
	}
	// Nobody else's personal object is touched.
	if count(`select count(*) from resources where id = 'del-res-other-personal'`) != 1 {
		t.Error("another user's personal object was removed")
	}

	type row struct {
		ownerID string
		owner   string
		users   []string
	}
	read := func(id string) row {
		t.Helper()
		var r row
		if err := pool.QueryRow(ctx, `select owner_user_id, owner, allowed_users from resources where id = $1`, id).Scan(&r.ownerID, &r.owner, &r.users); err != nil {
			t.Fatalf("read %s: %v", id, err)
		}
		return r
	}
	// Shared objects of the deleted user go to the admin who deleted them.
	for _, id := range []string{"del-res-shared-own", "del-res-shared-by-name", "del-res-own-shared-with-leaver-only"} {
		if r := read(id); r.ownerID != admin || r.owner != admin {
			t.Errorf("%s: owner is %q/%q, want the deleting admin", id, r.ownerID, r.owner)
		}
	}
	for id, want := range map[string][]string{
		// Others on the list stay.
		"del-res-shared-with-two": {third},
		// Shared with this one person only: the list must not become empty,
		// which would open the object to everyone. It names the owner.
		"del-res-shared-with-leaver-only":     {other},
		"del-res-own-shared-with-leaver-only": {admin},
		"del-res-nameless-owner":              {admin},
		// A group still restricts it, so the user list may be empty.
		"del-res-shared-with-leaver-and-group": {},
		// Was open to everyone before and stays so.
		"del-res-open": {},
	} {
		if r := read(id); !slices.Equal(r.users, want) {
			t.Errorf("%s: sharing list is %v, want %v", id, r.users, want)
		}
	}
}
