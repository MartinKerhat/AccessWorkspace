package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

const externalPasswordPlaceholder = "external-auth-managed"

// externalUsernamePrefix marks accounts created from a Microsoft sign-in
// (UpsertExternalUser). They have no usable local password.
const externalUsernamePrefix = "entra:"

// isLocalPasswordAccount reports whether the stored username belongs to an
// account that signs in with a workspace password.
func isLocalPasswordAccount(username string) bool {
	return !strings.HasPrefix(strings.TrimSpace(username), externalUsernamePrefix)
}

type Repository struct {
	db *pgxpool.Pool
}

func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{db: db}
}

// Login lockout: after maxFailedLogins consecutive bad passwords for an
// account from one client address, further attempts from that address are
// refused for lockoutDuration (growing with repeated locks). The counters
// are persisted, so a lock holds across replicas. The account-wide limit and
// the rest of the scheme are described in lockout.go.
const (
	maxFailedLogins = 8
	lockoutDuration = 15 * time.Minute
)

// ErrLockedOut is returned while an account is in its brute-force cooldown.
var ErrLockedOut = errors.New("account temporarily locked")

func (r *Repository) Authenticate(ctx context.Context, login, password string) (User, error) {
	user, _, err := r.authenticate(ctx, login, password)
	return user, err
}

// authenticate verifies a local sign-in and also returns the exact password
// variant that matched, so the caller derives the vault key from the same
// string the stored hash (and vault wrap) were made from.
//
// login is the username or, failing an exact username match, the email of
// exactly one local account. Users who joined through an invite or reset
// link were signed in automatically and may never have seen their username.
//
// Only local-password accounts can sign in here: Microsoft-provisioned rows
// carry a hash of a constant placeholder that must never work as a password.
func (r *Repository) authenticate(ctx context.Context, login, password string) (User, string, error) {
	login = strings.TrimSpace(login)
	if login == "" {
		return User{}, "", ErrUnauthenticated
	}
	rows, err := r.db.Query(ctx, `
		select id, display_name, email, groups, is_admin, workspace_blocked, direct_rights, password_hash,
		       failed_login_attempts, locked_until, lower(username) = lower($1) as username_match
		from app_users
		where (lower(username) = lower($1) or (email <> '' and lower(email) = lower($1)))
		  and username not like $2
		order by username_match desc
		limit 2
	`, login, externalUsernamePrefix+"%")
	if err != nil {
		return User{}, "", err
	}
	type candidate struct {
		user           User
		passwordHash   string
		blocked        bool
		failedAttempts int
		lockedUntil    *time.Time
		usernameMatch  bool
	}
	candidates := []candidate{}
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.user.ID, &c.user.Name, &c.user.Email, &c.user.Groups, &c.user.IsAdmin, &c.blocked, &c.user.DirectRights, &c.passwordHash,
			&c.failedAttempts, &c.lockedUntil, &c.usernameMatch); err != nil {
			rows.Close()
			return User{}, "", err
		}
		candidates = append(candidates, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return User{}, "", err
	}
	// An exact username wins; an email only counts when it names exactly one
	// local account (emails are not unique).
	if len(candidates) == 0 || (!candidates[0].usernameMatch && len(candidates) > 1) {
		// Spend the time a password check takes anyway. Answering at once for
		// a name that has no account would tell a caller, by the clock alone,
		// which names exist.
		spendPasswordCheckTime(password)
		return User{}, "", ErrUnauthenticated
	}
	c := candidates[0]
	user := c.user
	user.HasLocalPassword = true
	clientIP := sessionClientFrom(ctx).IP
	if c.lockedUntil != nil && c.lockedUntil.After(time.Now()) {
		return User{}, "", ErrLockedOut
	}
	if r.failureLocked(ctx, lockoutScopeLogin, user.ID, clientIP) {
		return User{}, "", ErrLockedOut
	}
	if c.blocked {
		return User{}, "", ErrBlocked
	}

	matched, ok := matchPassword(c.passwordHash, password)
	if !ok {
		r.recordFailure(ctx, lockoutScopeLogin, user.ID, clientIP, maxFailedLogins, lockoutDuration, maxLockoutDuration)
		r.recordFailedLogin(ctx, user.ID)
		return User{}, "", ErrUnauthenticated
	}
	// Successful password: clear any accumulated failure state — the
	// account-wide count, and this address's own.
	if c.failedAttempts != 0 || c.lockedUntil != nil {
		_, _ = r.db.Exec(ctx, `
			update app_users set failed_login_attempts = 0, locked_until = null where id = $1
		`, user.ID)
	}
	r.clearFailures(ctx, lockoutScopeLogin, user.ID, clientIP)
	return user, matched, nil
}

// matchPassword compares the password as typed, then with surrounding
// whitespace removed. Invite acceptance, user creation and password change
// all store the trimmed password, so a pasted value with a stray trailing
// space or newline must still sign in; the as-typed comparison keeps any
// untrimmed hash (the bootstrap admin from env) working.
var (
	decoyPasswordHash     []byte
	decoyPasswordHashOnce sync.Once
)

// spendPasswordCheckTime runs one password comparison against a hash nobody's
// password matches, so a sign-in attempt for an unknown name takes as long as
// one for a known name with a wrong password.
func spendPasswordCheckTime(password string) {
	decoyPasswordHashOnce.Do(func() {
		decoyPasswordHash, _ = bcrypt.GenerateFromPassword([]byte("decoy-"+uuid.NewString()), bcrypt.DefaultCost)
	})
	if len(decoyPasswordHash) > 0 {
		_ = bcrypt.CompareHashAndPassword(decoyPasswordHash, []byte(password))
	}
}

func matchPassword(hash, password string) (string, bool) {
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil {
		return password, true
	}
	if trimmed := strings.TrimSpace(password); trimmed != password && trimmed != "" {
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(trimmed)) == nil {
			return trimmed, true
		}
	}
	return "", false
}

// recordFailedLogin increments the failure counter and locks the account once
// it crosses the threshold. Best-effort: a logging/DB hiccup must not turn a
// bad password into a different error for the caller.
//
// The count is advanced inside one statement (parallel guesses used to read
// the same old count and each write it back plus one), and it starts again
// from one once a lock has run out. Before, the count stayed at the limit
// after a cooldown, so a single further wrong password — the owner's own
// typo, or one request from anyone who knew the user name — locked the
// account again for the full period.
func (r *Repository) recordFailedLogin(ctx context.Context, userID string) {
	// The right-hand sides read the row as it was before this statement, and
	// a concurrent statement on the same row waits and then sees this one's
	// result.
	_, _ = r.db.Exec(ctx, `
		update app_users
		set failed_login_attempts = case
				when locked_until is not null and locked_until <= now() then 1
				else failed_login_attempts + 1
			end,
		    locked_until = case
				when (case when locked_until is not null and locked_until <= now() then 1
				           else failed_login_attempts + 1 end) >= $2
				then now() + ($3 * interval '1 second')
				else null
			end
		where id = $1
	`, userID, maxAccountFailedLogins, int(lockoutDuration.Seconds()))
}

func (r *Repository) CreateSession(ctx context.Context, userID string, ttl time.Duration) (string, error) {
	token := uuid.NewString()
	client := sessionClientFrom(ctx)
	_, err := r.db.Exec(ctx, `
		insert into auth_sessions (token, user_id, expires_at, created_ip, user_agent)
		values ($1, $2, now() + ($3 * interval '1 second'), $4, $5)
	`, hashToken(token), userID, int(ttl.Seconds()), client.IP, client.UserAgent)
	if err != nil {
		return "", err
	}
	return token, nil
}

func (r *Repository) CreateBrowserExtensionConnectToken(ctx context.Context, userID string, mode Mode, ttl time.Duration, vaultPrivateKey []byte) (string, time.Time, error) {
	token := uuid.NewString()
	expiresAt := time.Now().UTC().Add(ttl)
	// Hand the caller's unlocked vault over to the extension: wrapped under
	// the raw connect token, it survives exactly one exchange.
	wrappedVaultKey := ""
	if len(vaultPrivateKey) > 0 {
		wrapped, err := vaultSeal(deriveSessionWrapKey(token), vaultPrivateKey)
		if err != nil {
			return "", time.Time{}, err
		}
		wrappedVaultKey = wrapped
	}
	_, err := r.db.Exec(ctx, `
		insert into browser_extension_connect_tokens (token, user_id, auth_mode, expires_at, vault_private_key)
		values ($1, $2, $3, $4, $5)
	`, hashToken(token), strings.TrimSpace(userID), string(mode), expiresAt, wrappedVaultKey)
	if err != nil {
		return "", time.Time{}, err
	}
	return token, expiresAt, nil
}

func (r *Repository) ExchangeBrowserExtensionConnectToken(ctx context.Context, token string) (string, Mode, []byte, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return "", "", nil, err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	var userID string
	var authMode string
	var wrappedVaultKey string
	err = tx.QueryRow(ctx, `
		delete from browser_extension_connect_tokens
		where token = $1 and expires_at > now()
		returning user_id, auth_mode, vault_private_key
	`, hashToken(token)).Scan(&userID, &authMode, &wrappedVaultKey)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", "", nil, ErrUnauthenticated
		}
		return "", "", nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return "", "", nil, err
	}
	// Unlock handover: only the raw connect token (never stored) opens this.
	vaultPrivateKey := openSessionVaultKey(token, wrappedVaultKey)
	return userID, Mode(authMode), vaultPrivateKey, nil
}

func (r *Repository) UpsertBrowserExtensionSession(ctx context.Context, userID string, installationID string, ttl time.Duration, vaultPrivateKey []byte) (string, error) {
	token := uuid.NewString()
	wrappedVaultKey := ""
	if len(vaultPrivateKey) > 0 {
		wrapped, err := vaultSeal(deriveSessionWrapKey(token), vaultPrivateKey)
		if err != nil {
			return "", err
		}
		wrappedVaultKey = wrapped
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if _, err := tx.Exec(ctx, `
		delete from browser_extension_sessions
		where installation_id = $1
	`, strings.TrimSpace(installationID)); err != nil {
		return "", err
	}

	client := sessionClientFrom(ctx)
	if _, err := tx.Exec(ctx, `
		insert into browser_extension_sessions (token, user_id, installation_id, expires_at, vault_private_key, created_ip, user_agent)
		values ($1, $2, $3, now() + ($4 * interval '1 second'), $5, $6, $7)
	`, hashToken(token), strings.TrimSpace(userID), strings.TrimSpace(installationID), int(ttl.Seconds()), wrappedVaultKey, client.IP, client.UserAgent); err != nil {
		return "", err
	}

	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return token, nil
}

func (r *Repository) UserByToken(ctx context.Context, token string) (User, error) {
	var user User
	var blocked bool
	var wrappedVaultKey string
	var username string
	tokenHash := hashToken(token)
	err := r.db.QueryRow(ctx, `
		select u.id, u.username, u.display_name, u.email, u.groups, u.is_admin, u.workspace_blocked, u.direct_rights, s.vault_private_key
		from auth_sessions s
		join app_users u on u.id = s.user_id
		where s.token = $1 and s.expires_at > now()
	`, tokenHash).Scan(&user.ID, &username, &user.Name, &user.Email, &user.Groups, &user.IsAdmin, &blocked, &user.DirectRights, &wrappedVaultKey)
	if err == nil {
		if blocked {
			return User{}, ErrBlocked
		}
		user.HasLocalPassword = isLocalPasswordAccount(username)
		user.VaultPrivateKey = openSessionVaultKey(token, wrappedVaultKey)
		// Best-effort activity stamp, throttled to one write per minute so a
		// busy tab does not turn every request into an update. Feeds the
		// "last active" column of the session list; never fails the request.
		_, _ = r.db.Exec(ctx, `
			update auth_sessions set last_used_at = now()
			where token = $1 and last_used_at < now() - interval '1 minute'
		`, tokenHash)
		return user, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return User{}, err
	}

	err = r.db.QueryRow(ctx, `
		select u.id, u.username, u.display_name, u.email, u.groups, u.is_admin, u.workspace_blocked, u.direct_rights, s.vault_private_key
		from browser_extension_sessions s
		join app_users u on u.id = s.user_id
		where s.token = $1 and s.expires_at > now()
	`, tokenHash).Scan(&user.ID, &username, &user.Name, &user.Email, &user.Groups, &user.IsAdmin, &blocked, &user.DirectRights, &wrappedVaultKey)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, ErrUnauthenticated
		}
		return User{}, err
	}
	user.HasLocalPassword = isLocalPasswordAccount(username)
	user.VaultPrivateKey = openSessionVaultKey(token, wrappedVaultKey)
	if _, touchErr := r.db.Exec(ctx, `
		update browser_extension_sessions
		set last_used_at = now()
		where token = $1
	`, tokenHash); touchErr != nil {
		return User{}, touchErr
	}
	if blocked {
		return User{}, ErrBlocked
	}
	return user, nil
}

func (r *Repository) IsBlocked(ctx context.Context, userID string) (bool, error) {
	var blocked bool
	err := r.db.QueryRow(ctx, `
		select workspace_blocked
		from app_users
		where id = $1
	`, strings.TrimSpace(userID)).Scan(&blocked)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return blocked, nil
}

func (r *Repository) ResolveAuthorization(ctx context.Context, user User, defaultDirectRightsJSON string) (User, error) {
	if strings.TrimSpace(user.ID) != "" {
		if storedDirectRights, err := r.userDirectRightsByID(ctx, user.ID); err != nil {
			return User{}, err
		} else if len(storedDirectRights) > 0 {
			user.DirectRights = uniqueNormalized(append(user.DirectRights, storedDirectRights...))
		}
	}

	localGroups, err := r.ListLocalGroups(ctx)
	if err != nil {
		return User{}, err
	}

	directRights, err := r.loadDirectRightsMap(ctx, defaultDirectRightsJSON)
	if err != nil {
		return User{}, err
	}

	return resolveAuthorizationFromInputs(user, localGroups, directRights), nil
}

func (r *Repository) DeleteSession(ctx context.Context, token string) error {
	_, err := r.db.Exec(ctx, `
		with deleted_auth as (
			delete from auth_sessions where token = $1
		)
		delete from browser_extension_sessions where token = $1
	`, hashToken(token))
	return err
}

func (r *Repository) UpsertExternalUser(ctx context.Context, user User) error {
	passwordHash, err := HashPassword(externalPasswordPlaceholder)
	if err != nil {
		return err
	}

	if user.Groups == nil {
		user.Groups = []string{}
	}

	username := "entra:" + user.ID
	_, err = r.db.Exec(ctx, `
		insert into app_users (id, username, display_name, email, password_hash, groups, is_admin, updated_at)
		values ($1, $2, $3, $4, $5, $6, $7, now())
		on conflict (id) do update
		set display_name = excluded.display_name,
		    email = excluded.email,
		    groups = excluded.groups,
		    is_admin = excluded.is_admin,
		    updated_at = now()
	`, user.ID, username, user.Name, user.Email, passwordHash, user.Groups, user.IsAdmin)
	return err
}

func (r *Repository) ListLocalGroups(ctx context.Context) ([]LocalGroup, error) {
	rows, err := r.db.Query(ctx, `
		select name, description, rights, mapped_external_groups, assigned_user_ids
		from local_groups
		order by name asc
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := []LocalGroup{}
	for rows.Next() {
		var item LocalGroup
		if err := rows.Scan(&item.Name, &item.Description, &item.Rights, &item.MappedExternalGroups, &item.AssignedUserIDs); err != nil {
			return nil, err
		}
		item.Rights = uniqueNormalized(item.Rights)
		item.MappedExternalGroups = uniqueNormalized(item.MappedExternalGroups)
		item.AssignedUserIDs = uniqueNormalized(item.AssignedUserIDs)
		items = append(items, item)
	}
	return items, rows.Err()
}

func (r *Repository) listStoredUsers(ctx context.Context) ([]User, error) {
	rows, err := r.db.Query(ctx, `
		select id, display_name, email, groups, is_admin, workspace_blocked, direct_rights
		from app_users
		order by display_name asc, email asc
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := []User{}
	for rows.Next() {
		var item User
		if err := rows.Scan(&item.ID, &item.Name, &item.Email, &item.Groups, &item.IsAdmin, &item.Blocked, &item.DirectRights); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (r *Repository) CreateUser(ctx context.Context, input CreateUserInput) (string, error) {
	input.Username = strings.TrimSpace(strings.ToLower(input.Username))
	input.DisplayName = strings.TrimSpace(input.DisplayName)
	input.Email = strings.TrimSpace(strings.ToLower(input.Email))
	input.Password = strings.TrimSpace(input.Password)
	input.DirectLocalGroups = uniqueNormalized(input.DirectLocalGroups)

	// No password = invite-pending account: the marker is not a valid bcrypt
	// hash, so login is impossible until the invite link sets a real one.
	passwordHash := invitePendingPasswordHash
	if input.Password != "" {
		hash, err := HashPassword(input.Password)
		if err != nil {
			return "", err
		}
		passwordHash = hash
	}

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	rows, err := tx.Query(ctx, `
		select name, description, rights, mapped_external_groups, assigned_user_ids
		from local_groups
		order by name asc
	`)
	if err != nil {
		return "", err
	}
	localGroups := []LocalGroup{}
	for rows.Next() {
		var group LocalGroup
		if err := rows.Scan(&group.Name, &group.Description, &group.Rights, &group.MappedExternalGroups, &group.AssignedUserIDs); err != nil {
			rows.Close()
			return "", err
		}
		group.Rights = uniqueNormalized(group.Rights)
		group.MappedExternalGroups = uniqueNormalized(group.MappedExternalGroups)
		group.AssignedUserIDs = uniqueNormalized(group.AssignedUserIDs)
		localGroups = append(localGroups, group)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return "", err
	}
	rows.Close()

	validGroups := map[string]struct{}{}
	for _, group := range localGroups {
		validGroups[group.Name] = struct{}{}
	}
	for _, name := range input.DirectLocalGroups {
		if _, ok := validGroups[name]; !ok {
			return "", fmt.Errorf("%w: one or more local groups do not exist", ErrInvalidInput)
		}
	}

	id := uuid.NewString()
	if _, err := tx.Exec(ctx, `
		insert into app_users (id, username, display_name, email, password_hash, groups, is_admin, workspace_blocked, updated_at)
		values ($1, $2, $3, $4, $5, $6, $7, $8, now())
	`, id, input.Username, input.DisplayName, input.Email, passwordHash, []string{}, input.IsAdmin, input.Blocked); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			switch {
			case strings.Contains(pgErr.ConstraintName, "username"):
				return "", fmt.Errorf("%w: username already exists", ErrInvalidInput)
			case strings.Contains(pgErr.ConstraintName, "email"):
				return "", fmt.Errorf("%w: email already exists", ErrInvalidInput)
			default:
				return "", fmt.Errorf("%w: user already exists", ErrInvalidInput)
			}
		}
		return "", err
	}

	selectedGroups := map[string]struct{}{}
	for _, name := range input.DirectLocalGroups {
		selectedGroups[name] = struct{}{}
	}
	for _, group := range localGroups {
		assignments := append([]string{}, group.AssignedUserIDs...)
		if _, ok := selectedGroups[group.Name]; ok {
			assignments = append(assignments, id)
		}
		assignments = uniqueNormalized(assignments)
		if _, err := tx.Exec(ctx, `
			update local_groups
			set assigned_user_ids = $2, updated_at = now()
			where name = $1
		`, group.Name, assignments); err != nil {
			return "", err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return id, nil
}

func (r *Repository) userByID(ctx context.Context, id string) (User, error) {
	var item User
	var username string
	err := r.db.QueryRow(ctx, `
		select id, username, display_name, email, groups, is_admin, workspace_blocked, direct_rights
		from app_users
		where id = $1
	`, strings.TrimSpace(id)).Scan(&item.ID, &username, &item.Name, &item.Email, &item.Groups, &item.IsAdmin, &item.Blocked, &item.DirectRights)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, err
	}
	item.HasLocalPassword = isLocalPasswordAccount(username)
	if item.HasLocalPassword {
		item.Username = username
	}
	return item, nil
}

// DeleteUser removes a user and cascades cleanup of everything tied to that
// user's identity. Personal resources (owner_user_id + personal) are deleted
// outright — they are secrets only the owner could ever see, so once the owner
// is gone they must not linger in the database. Sessions, tokens, and
// notifications are removed by ON DELETE CASCADE from app_users; personal
// resources, the user's connection credential overrides, and local-group
// assignments have no FK to app_users and are cleaned up explicitly here.
//
// Shared resources owned by the user are kept (the team still needs them) but
// their ownership is transferred to newOwner (the admin performing the deletion)
// so no shared object is left pointing at a deleted account. owner is a required
// field, so ownership must be reassigned rather than cleared.
//
// A shared object can be tied to the user two ways: by owner_user_id (set for
// personal→shared conversions) or only by the free-text owner display name (set
// when an admin creates a shared object and picks the user as owner —
// owner_user_id stays empty in that case). We match on either so both are caught.
func (r *Repository) DeleteUser(ctx context.Context, id string, targetName string, newOwnerID string, newOwnerName string) (DeleteUserResult, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return DeleteUserResult{}, ErrNotFound
	}
	targetName = strings.TrimSpace(targetName)
	newOwnerID = strings.TrimSpace(newOwnerID)
	newOwnerName = strings.TrimSpace(newOwnerName)
	if newOwnerName == "" {
		return DeleteUserResult{}, fmt.Errorf("%w: a replacement owner is required to reassign shared resources", ErrInvalidInput)
	}

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return DeleteUserResult{}, err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	var exists bool
	if err := tx.QueryRow(ctx, `select exists(select 1 from app_users where id = $1)`, id).Scan(&exists); err != nil {
		return DeleteUserResult{}, err
	}
	if !exists {
		return DeleteUserResult{}, ErrNotFound
	}

	// Delete the user's personal resources. resource_secrets,
	// connection_user_password_overrides referencing them, and any notification
	// policies/rows keyed on the resource are removed via ON DELETE CASCADE.
	tag, err := tx.Exec(ctx, `delete from resources where owner_user_id = $1 and personal = true`, id)
	if err != nil {
		return DeleteUserResult{}, err
	}
	personalDeleted := int(tag.RowsAffected())

	// Transfer the user's shared resources to the replacement owner so none is
	// left owned by a deleted account (owner is a required field). Match by the
	// owner_user_id link OR the owner display name so admin-created shared objects
	// (which carry only the name) are reassigned too.
	reassignTag, err := tx.Exec(ctx, `
		update resources
		set owner_user_id = $2, owner = $3, updated_at = now()
		where personal = false
		  and (owner_user_id = $1 or ($4 <> '' and owner = $4))
	`, id, newOwnerID, newOwnerName, targetName)
	if err != nil {
		return DeleteUserResult{}, err
	}
	sharedReassigned := int(reassignTag.RowsAffected())

	// Take the user out of the sharing lists of other people's objects. A
	// Microsoft account keeps its id, so without this a deleted user who signs
	// in again would get back everything that had been shared with them.
	// An object whose lists would end up empty is not left that way: empty
	// lists mean "everyone with access to the category", which would open an
	// object that was shared with this one person only. Its list then names
	// its owner, who has access anyway, so nobody gains anything.
	if _, err := tx.Exec(ctx, `
		update resources
		set allowed_users = case
		      when cardinality(array_remove(allowed_users, $1)) > 0 or cardinality(allowed_groups) > 0
		        then array_remove(allowed_users, $1)
		      when coalesce(nullif(owner_user_id, ''), $2) <> ''
		        then array[coalesce(nullif(owner_user_id, ''), $2)]
		      else allowed_users
		    end,
		    updated_at = now()
		where $1 = any(allowed_users)
	`, id, newOwnerID); err != nil {
		return DeleteUserResult{}, err
	}

	// Remove the user's personal credential overrides on connections they don't own.
	if _, err := tx.Exec(ctx, `delete from connection_user_password_overrides where user_id = $1`, id); err != nil {
		return DeleteUserResult{}, err
	}

	// Drop the user from every local group's assignment list.
	if _, err := tx.Exec(ctx, `
		update local_groups
		set assigned_user_ids = array_remove(assigned_user_ids, $1), updated_at = now()
		where $1 = any(assigned_user_ids)
	`, id); err != nil {
		return DeleteUserResult{}, err
	}

	// Finally remove the account; FK cascades clear sessions, extension tokens,
	// and app-registration notifications.
	if _, err := tx.Exec(ctx, `delete from app_users where id = $1`, id); err != nil {
		return DeleteUserResult{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return DeleteUserResult{}, err
	}
	return DeleteUserResult{
		PersonalResourcesDeleted:  personalDeleted,
		SharedResourcesReassigned: sharedReassigned,
	}, nil
}

func (r *Repository) countAdmins(ctx context.Context) (int, error) {
	var count int
	if err := r.db.QueryRow(ctx, `select count(*) from app_users where is_admin = true`).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (r *Repository) CreateLocalGroup(ctx context.Context, input LocalGroupInput) error {
	input = normalizeLocalGroupInput(input)
	_, err := r.db.Exec(ctx, `
		insert into local_groups (name, description, rights, mapped_external_groups, assigned_user_ids, updated_at)
		values ($1, $2, $3, $4, $5, now())
	`, input.Name, input.Description, input.Rights, input.MappedExternalGroups, input.AssignedUserIDs)
	return err
}

func (r *Repository) UpdateLocalGroup(ctx context.Context, name string, input LocalGroupInput) error {
	input = normalizeLocalGroupInput(input)
	_, err := r.db.Exec(ctx, `
		update local_groups
		set description = $2,
		    rights = $3,
		    mapped_external_groups = $4,
		    assigned_user_ids = $5,
		    updated_at = now()
		where name = $1
	`, strings.TrimSpace(name), input.Description, input.Rights, input.MappedExternalGroups, input.AssignedUserIDs)
	return err
}

func (r *Repository) UpdateUserAccess(ctx context.Context, id string, input UserAccessUpdateInput) error {
	id = strings.TrimSpace(id)
	input.DirectLocalGroups = uniqueNormalized(input.DirectLocalGroups)
	input.DirectRights = uniqueNormalized(input.DirectRights)

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	var email string
	if err := tx.QueryRow(ctx, `select email from app_users where id = $1`, id).Scan(&email); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}

	rows, err := tx.Query(ctx, `
		select name, description, rights, mapped_external_groups, assigned_user_ids
		from local_groups
		order by name asc
	`)
	if err != nil {
		return err
	}
	localGroups := []LocalGroup{}
	for rows.Next() {
		var group LocalGroup
		if err := rows.Scan(&group.Name, &group.Description, &group.Rights, &group.MappedExternalGroups, &group.AssignedUserIDs); err != nil {
			rows.Close()
			return err
		}
		group.Rights = uniqueNormalized(group.Rights)
		group.MappedExternalGroups = uniqueNormalized(group.MappedExternalGroups)
		group.AssignedUserIDs = uniqueNormalized(group.AssignedUserIDs)
		localGroups = append(localGroups, group)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	validGroups := map[string]struct{}{}
	for _, group := range localGroups {
		validGroups[group.Name] = struct{}{}
	}
	for _, name := range input.DirectLocalGroups {
		if _, ok := validGroups[name]; !ok {
			return ErrInvalidInput
		}
	}

	selectedGroups := map[string]struct{}{}
	for _, name := range input.DirectLocalGroups {
		selectedGroups[name] = struct{}{}
	}

	for _, group := range localGroups {
		assignments := make([]string, 0, len(group.AssignedUserIDs)+1)
		for _, assigned := range group.AssignedUserIDs {
			if assigned == id || assigned == email {
				continue
			}
			assignments = append(assignments, assigned)
		}
		if _, ok := selectedGroups[group.Name]; ok {
			assignments = append(assignments, id)
		}
		assignments = uniqueNormalized(assignments)
		if _, err := tx.Exec(ctx, `
			update local_groups
			set assigned_user_ids = $2, updated_at = now()
			where name = $1
		`, group.Name, assignments); err != nil {
			return err
		}
	}

	if _, err := tx.Exec(ctx, `
		update app_users
		set workspace_blocked = $2,
		    direct_rights = $3,
		    updated_at = now()
		where id = $1
	`, id, input.Blocked, input.DirectRights); err != nil {
		return err
	}

	if input.Blocked {
		if _, err := tx.Exec(ctx, `delete from auth_sessions where user_id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from browser_extension_sessions where user_id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from browser_extension_connect_tokens where user_id = $1`, id); err != nil {
			return err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return nil
}

func (r *Repository) userDirectRightsByID(ctx context.Context, id string) ([]string, error) {
	var directRights []string
	err := r.db.QueryRow(ctx, `
		select direct_rights
		from app_users
		where id = $1
	`, strings.TrimSpace(id)).Scan(&directRights)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return uniqueNormalized(directRights), nil
}

func (r *Repository) loadDirectRightsMap(ctx context.Context, fallback string) (map[string][]string, error) {
	value := strings.TrimSpace(fallback)
	if err := r.db.QueryRow(ctx, `select value from admin_settings where key = 'entra_direct_rights_json'`).Scan(&value); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if strings.TrimSpace(value) == "" {
		return map[string][]string{}, nil
	}

	var parsed map[string][]string
	if err := json.Unmarshal([]byte(value), &parsed); err != nil {
		return nil, err
	}
	for key, rights := range parsed {
		parsed[key] = uniqueNormalized(rights)
	}
	return parsed, nil
}

func normalizeLocalGroupInput(input LocalGroupInput) LocalGroupInput {
	input.Name = strings.TrimSpace(input.Name)
	input.Description = strings.TrimSpace(input.Description)
	input.Rights = uniqueNormalized(input.Rights)
	input.MappedExternalGroups = uniqueNormalized(input.MappedExternalGroups)
	input.AssignedUserIDs = uniqueNormalized(input.AssignedUserIDs)
	return input
}

func uniqueNormalized(values []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func HashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}
