package auth

import (
	"context"
	"log"
	"strings"
	"time"
)

// Guess limiting, in three layers.
//
//  1. Per account and client address (auth_failures, scope "login"): eight
//     wrong passwords in a row lock that pair. The cooldown starts at
//     lockoutDuration and doubles with every further lock, up to
//     maxLockoutDuration; a successful sign-in from that address clears it.
//     Because the lock belongs to the pair, someone guessing from their own
//     address locks only themselves — the account's owner still gets in.
//  2. Per account, all addresses together (app_users): a much higher number
//     of consecutive failures locks the account for lockoutDuration. This is
//     the brake on guessing spread over many addresses.
//  3. Per user for what a signed-in session can guess at: the personal-vault
//     passphrase (scope "vault") and the current password on a password
//     change (scope "password").
//
// The per-address API throttle (api.ipRateLimiter) sits in front of all three.
const (
	lockoutScopeLogin    = "login"
	lockoutScopeVault    = "vault"
	lockoutScopePassword = "password"

	// maxAccountFailedLogins is the account-wide limit across all addresses.
	maxAccountFailedLogins = 64
	// maxFailedSessionGuesses limits vault-unlock and current-password guesses.
	maxFailedSessionGuesses = 10
	// maxLockoutDuration caps the growing per-address cooldown.
	maxLockoutDuration = 24 * time.Hour
)

// failureLocked reports whether the scope/user/address triple is cooling down.
// A storage error counts as "not locked": guess limiting must never be what
// keeps every user out.
func (r *Repository) failureLocked(ctx context.Context, scope, userID, clientIP string) bool {
	var locked bool
	err := r.db.QueryRow(ctx, `
		select exists(
			select 1 from auth_failures
			where scope = $1 and user_id = $2 and client_ip = $3 and locked_until > now()
		)
	`, scope, strings.TrimSpace(userID), strings.TrimSpace(clientIP)).Scan(&locked)
	if err != nil {
		log.Printf("auth lockout: check %s failed: %v", scope, err)
		return false
	}
	return locked
}

// recordFailure counts one failure in a single statement, so parallel guesses
// cannot slip past the limit by all reading the same old count. When the count
// reaches threshold the triple is locked for base, doubled per earlier lock,
// at most ceiling (pass ceiling == base for a fixed cooldown). Best-effort: a
// storage error must not turn a wrong password into a different answer.
func (r *Repository) recordFailure(ctx context.Context, scope, userID, clientIP string, threshold int, base, ceiling time.Duration) {
	_, err := r.db.Exec(ctx, `
		insert into auth_failures as f (scope, user_id, client_ip, failed_attempts, lock_count, locked_until, updated_at)
		values ($1, $2, $3, 1, 0, null, now())
		on conflict (scope, user_id, client_ip) do update set
			failed_attempts = case when f.failed_attempts + 1 >= $4 then 0 else f.failed_attempts + 1 end,
			lock_count = case when f.failed_attempts + 1 >= $4 then f.lock_count + 1 else f.lock_count end,
			locked_until = case
				when f.failed_attempts + 1 >= $4
				then now() + least($6::bigint, $5::bigint * power(2, least(f.lock_count, 20))::bigint) * interval '1 second'
				else f.locked_until
			end,
			updated_at = now()
	`, scope, strings.TrimSpace(userID), strings.TrimSpace(clientIP), threshold, int64(base.Seconds()), int64(ceiling.Seconds()))
	if err != nil {
		log.Printf("auth lockout: record %s failure failed: %v", scope, err)
		return
	}
	// Rows nobody has touched for a day carry no state worth keeping (the
	// longest cooldown is a day); dropping them here keeps the table small.
	_, _ = r.db.Exec(ctx, `delete from auth_failures where updated_at < now() - interval '2 days'`)
}

// clearFailures forgets the failures of one triple after a success.
func (r *Repository) clearFailures(ctx context.Context, scope, userID, clientIP string) {
	_, _ = r.db.Exec(ctx, `
		delete from auth_failures where scope = $1 and user_id = $2 and client_ip = $3
	`, scope, strings.TrimSpace(userID), strings.TrimSpace(clientIP))
}

// sessionGuessLocked / recordSessionGuess / clearSessionGuesses are the
// per-user form used for vault unlock and password change.
func (r *Repository) sessionGuessLocked(ctx context.Context, scope, userID string) bool {
	return r.failureLocked(ctx, scope, userID, "")
}

func (r *Repository) recordSessionGuess(ctx context.Context, scope, userID string) {
	r.recordFailure(ctx, scope, userID, "", maxFailedSessionGuesses, lockoutDuration, lockoutDuration)
}

func (r *Repository) clearSessionGuesses(ctx context.Context, scope, userID string) {
	r.clearFailures(ctx, scope, userID, "")
}
