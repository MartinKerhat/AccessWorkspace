-- Failed-attempt counters that are narrower than "the whole account":
--   'login'    — wrong sign-in passwords for one account from one client
--                address. Locking the pair, not the account, means someone
--                guessing from their own address cannot keep the real user
--                locked out.
--   'vault'    — wrong passphrase / passkey secret on personal-vault unlock.
--   'password' — wrong current password on "change password".
-- The last two are per user (client_ip stays empty): they are reached only
-- with a signed-in session.
--
-- failed_attempts counts consecutive failures since the last success or the
-- last lock; lock_count counts consecutive locks, so a cooldown can grow.
-- A success deletes the row. The account-wide sign-in counter stays on
-- app_users (failed_login_attempts, locked_until).
create table if not exists auth_failures (
    scope text not null,
    user_id text not null references app_users(id) on delete cascade,
    client_ip text not null default '',
    failed_attempts integer not null default 0,
    lock_count integer not null default 0,
    locked_until timestamp with time zone,
    updated_at timestamp with time zone not null default now(),
    primary key (scope, user_id, client_ip)
);

create index if not exists auth_failures_updated_at_idx on auth_failures (updated_at);
