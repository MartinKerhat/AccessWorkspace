package auth

// Verification of the per-address sign-in lock, the account-wide limit and
// the vault-unlock lock against a throwaway database. Runs only when
// VERIFY_DATABASE_URL is set.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/db"
	"github.com/jackc/pgx/v5/pgxpool"
)

const lockoutTestPassword = "correct-horse-battery"

func lockoutTestRepo(t *testing.T, userID string) (*Repository, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("VERIFY_DATABASE_URL")
	if dsn == "" {
		t.Skip("VERIFY_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	hash, err := HashPassword(lockoutTestPassword)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		insert into app_users (id, username, display_name, email, password_hash)
		values ($1, $1, 'Lock Scope User', $1 || '@example.com', $2)
		on conflict (id) do update set password_hash = excluded.password_hash,
			failed_login_attempts = 0, locked_until = null
	`, userID, hash); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := pool.Exec(ctx, `delete from auth_failures where user_id = $1`, userID); err != nil {
		t.Fatalf("reset failures: %v", err)
	}
	return NewRepository(pool), pool
}

func fromAddress(ip string) context.Context {
	return WithSessionClient(context.Background(), SessionClient{IP: ip})
}

func failLogins(t *testing.T, repo *Repository, userID, ip string, times int) {
	t.Helper()
	for i := 0; i < times; i++ {
		if _, err := repo.Authenticate(fromAddress(ip), userID, "wrong"); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("wrong password %d from %s: got %v, want ErrUnauthenticated", i+1, ip, err)
		}
	}
}

// Someone guessing from their own address locks that address, not the owner.
func TestLoginLockIsPerAddress(t *testing.T) {
	const user = "lock-per-address"
	repo, _ := lockoutTestRepo(t, user)

	failLogins(t, repo, user, "198.51.100.7", maxFailedLogins)
	if _, err := repo.Authenticate(fromAddress("198.51.100.7"), user, lockoutTestPassword); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("the guessing address must be locked, got %v", err)
	}
	if _, err := repo.Authenticate(fromAddress("203.0.113.20"), user, lockoutTestPassword); err != nil {
		t.Fatalf("the owner signing in from another address must get in, got %v", err)
	}
	// The owner's success does not unlock the guesser.
	if _, err := repo.Authenticate(fromAddress("198.51.100.7"), user, lockoutTestPassword); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("the guessing address must stay locked, got %v", err)
	}
}

// After a cooldown the count starts again (one typo does not lock again), and
// a second lock lasts longer than the first.
func TestLoginLockRestartsAfterCooldownAndGrows(t *testing.T) {
	const user = "lock-grows"
	const ip = "198.51.100.8"
	repo, pool := lockoutTestRepo(t, user)
	ctx := context.Background()

	lockLength := func() time.Duration {
		var seconds float64
		if err := pool.QueryRow(ctx, `
			select extract(epoch from locked_until - now()) from auth_failures
			where scope = 'login' and user_id = $1 and client_ip = $2
		`, user, ip).Scan(&seconds); err != nil {
			t.Fatalf("read lock: %v", err)
		}
		return time.Duration(seconds * float64(time.Second))
	}
	expire := func() {
		if _, err := pool.Exec(ctx, `update auth_failures set locked_until = now() - interval '1 second' where user_id = $1`, user); err != nil {
			t.Fatalf("expire: %v", err)
		}
	}

	failLogins(t, repo, user, ip, maxFailedLogins)
	first := lockLength()
	if first < lockoutDuration-time.Minute || first > lockoutDuration+time.Minute {
		t.Fatalf("first lock lasts %s, want about %s", first, lockoutDuration)
	}

	expire()
	// One wrong password after the cooldown: still allowed to try again.
	failLogins(t, repo, user, ip, 1)
	if _, err := repo.Authenticate(fromAddress(ip), user, "wrong"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("a single typo after a cooldown must not lock again, got %v", err)
	}
	failLogins(t, repo, user, ip, maxFailedLogins-2)
	second := lockLength()
	if second < 2*lockoutDuration-time.Minute || second > 2*lockoutDuration+time.Minute {
		t.Fatalf("second lock lasts %s, want about %s", second, 2*lockoutDuration)
	}

	// The cooldown never grows past the ceiling.
	if _, err := pool.Exec(ctx, `update auth_failures set lock_count = 15, locked_until = now() - interval '1 second' where user_id = $1`, user); err != nil {
		t.Fatalf("age lock: %v", err)
	}
	failLogins(t, repo, user, ip, maxFailedLogins)
	if capped := lockLength(); capped > maxLockoutDuration+time.Minute {
		t.Fatalf("lock lasts %s, more than the %s ceiling", capped, maxLockoutDuration)
	}

	// A success from that address wipes its history.
	expire()
	if _, err := repo.Authenticate(fromAddress(ip), user, lockoutTestPassword); err != nil {
		t.Fatalf("correct password after the cooldown: %v", err)
	}
	var rows int
	if err := pool.QueryRow(ctx, `select count(*) from auth_failures where user_id = $1`, user).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("failures left after a success: %d (%v)", rows, err)
	}
}

// Guessing spread over many addresses is stopped by the account-wide limit,
// and that limit also restarts after its cooldown.
func TestAccountWideLoginLimit(t *testing.T) {
	const user = "lock-account-wide"
	repo, pool := lockoutTestRepo(t, user)
	ctx := context.Background()

	for i := 0; i < maxAccountFailedLogins; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i+1) // a fresh address every time
		if _, err := repo.Authenticate(fromAddress(ip), user, "wrong"); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("attempt %d: got %v, want ErrUnauthenticated", i+1, err)
		}
	}
	if _, err := repo.Authenticate(fromAddress("203.0.113.99"), user, lockoutTestPassword); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("after %d failures across addresses the account must be locked, got %v", maxAccountFailedLogins, err)
	}

	if _, err := pool.Exec(ctx, `update app_users set locked_until = now() - interval '1 second' where id = $1`, user); err != nil {
		t.Fatalf("expire: %v", err)
	}
	// One more failure after the cooldown must not lock the account again.
	failLogins(t, repo, user, "203.0.113.50", 1)
	if _, err := repo.Authenticate(fromAddress("203.0.113.99"), user, lockoutTestPassword); err != nil {
		t.Fatalf("one failure after the cooldown locked the account again: %v", err)
	}
	var attempts int
	if err := pool.QueryRow(ctx, `select failed_login_attempts from app_users where id = $1`, user).Scan(&attempts); err != nil || attempts != 0 {
		t.Fatalf("account counter after a success: %d (%v)", attempts, err)
	}
}

// Guesses sent at the same moment are all counted.
func TestParallelFailuresAreAllCounted(t *testing.T) {
	const user = "lock-parallel"
	repo, pool := lockoutTestRepo(t, user)
	ctx := context.Background()

	const parallel = 6 // below the per-address limit, so none is refused early
	var wg sync.WaitGroup
	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = repo.Authenticate(fromAddress("198.51.100.9"), user, "wrong")
		}()
	}
	wg.Wait()

	var pair, account int
	if err := pool.QueryRow(ctx, `select failed_attempts from auth_failures where scope = 'login' and user_id = $1`, user).Scan(&pair); err != nil {
		t.Fatalf("read pair counter: %v", err)
	}
	if err := pool.QueryRow(ctx, `select failed_login_attempts from app_users where id = $1`, user).Scan(&account); err != nil {
		t.Fatalf("read account counter: %v", err)
	}
	if pair != parallel || account != parallel {
		t.Fatalf("after %d parallel failures the counters read pair=%d account=%d", parallel, pair, account)
	}
}

// Ten wrong vault passphrases lock unlocking for that user; the right one is
// refused while the lock lasts and works again afterwards.
func TestVaultUnlockLock(t *testing.T) {
	const user = "lock-vault"
	repo, pool := lockoutTestRepo(t, user)
	ctx := context.Background()
	service := &Service{repo: repo}

	if _, err := pool.Exec(ctx, `delete from user_vaults where user_id = $1`, user); err != nil {
		t.Fatalf("reset vault: %v", err)
	}
	if _, err := repo.SetupVaultWithPassphrase(ctx, user, "open sesame 42"); err != nil {
		t.Fatalf("set up vault: %v", err)
	}
	account := User{ID: user}

	for i := 0; i < maxFailedSessionGuesses; i++ {
		if err := service.UnlockVault(ctx, account, "token", "not the passphrase"); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("wrong passphrase %d: got %v, want ErrUnauthenticated", i+1, err)
		}
	}
	if err := service.UnlockVault(ctx, account, "token", "open sesame 42"); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("after %d wrong passphrases unlocking must be locked, got %v", maxFailedSessionGuesses, err)
	}
	// Sign-in is a different lock and is not affected.
	if _, err := repo.Authenticate(fromAddress("203.0.113.5"), user, lockoutTestPassword); err != nil {
		t.Fatalf("a locked vault must not lock sign-in: %v", err)
	}

	if _, err := pool.Exec(ctx, `update auth_failures set locked_until = now() - interval '1 second' where user_id = $1 and scope = 'vault'`, user); err != nil {
		t.Fatalf("expire: %v", err)
	}
	if err := service.UnlockVault(ctx, account, "token", "open sesame 42"); err != nil {
		t.Fatalf("the right passphrase after the cooldown: %v", err)
	}
	var rows int
	if err := pool.QueryRow(ctx, `select count(*) from auth_failures where user_id = $1 and scope = 'vault'`, user).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("vault failures left after a success: %d (%v)", rows, err)
	}
}
