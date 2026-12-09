package resources

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/db"
	"github.com/jackc/pgx/v5/pgxpool"
)

// versionedKEKProvider stands in for a Key Vault key with versions: a wrap
// records the version that made it, unwrap needs that version to be enabled,
// and new wraps use the current one.
type versionedKEKProvider struct {
	current  string
	disabled map[string]bool
}

type versionedWrap struct {
	Version string `json:"v"`
	Data    []byte `json:"d"`
}

func (p *versionedKEKProvider) ID() string { return "akv" }

func (p *versionedKEKProvider) WrapDEK(_ context.Context, dek []byte) ([]byte, error) {
	data := make([]byte, len(dek))
	for i, b := range dek {
		data[i] = b ^ 0x5C
	}
	return json.Marshal(versionedWrap{Version: p.current, Data: data})
}

func (p *versionedKEKProvider) UnwrapDEK(_ context.Context, wrapped []byte) ([]byte, error) {
	var wrap versionedWrap
	if err := json.Unmarshal(wrapped, &wrap); err != nil {
		return nil, err
	}
	if p.disabled[wrap.Version] {
		return nil, errors.New("key version " + wrap.Version + " is disabled")
	}
	dek := make([]byte, len(wrap.Data))
	for i, b := range wrap.Data {
		dek[i] = b ^ 0x5C
	}
	return dek, nil
}

func (p *versionedKEKProvider) WrappedByCurrentKey(wrapped []byte) bool {
	var wrap versionedWrap
	if err := json.Unmarshal(wrapped, &wrap); err != nil {
		return true
	}
	return wrap.Version == p.current
}

func wrapVersionOf(t *testing.T, envelope string) string {
	t.Helper()
	parts := strings.SplitN(envelope, ":", 6)
	if len(parts) != 6 {
		t.Fatalf("not an envelope: %q", envelope)
	}
	raw, err := base64.StdEncoding.DecodeString(parts[4])
	if err != nil {
		t.Fatalf("wrapped key: %v", err)
	}
	var wrap versionedWrap
	if err := json.Unmarshal(raw, &wrap); err != nil {
		t.Fatalf("wrapped key: %v", err)
	}
	return wrap.Version
}

func TestSecretCipherRewrapsToTheCurrentKeyVersion(t *testing.T) {
	ctx := context.Background()
	provider := &versionedKEKProvider{current: "v1", disabled: map[string]bool{}}
	// Through the cache, as the application wires it.
	cipher := NewSecretCipher("test-key")
	cipher.UseKEKProvider(NewCachingKEKProvider(provider, time.Minute))

	old, err := cipher.EncryptForStorage(ctx, " the password ", SecretClassShared)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if cipher.NeedsRewrap(old) {
		t.Fatal("a value under the current key version must not need a rewrap")
	}

	// The key is rotated in the vault: a new version becomes current.
	provider.current = "v2"
	if !cipher.NeedsRewrap(old) {
		t.Fatal("a value under an older key version must need a rewrap")
	}
	if plain, err := cipher.DecryptFromStorage(ctx, old); err != nil || plain != " the password " {
		t.Fatalf("the old version must still open before the rewrap: %q, %v", plain, err)
	}

	moved, err := cipher.RewrapForStorage(ctx, old)
	if err != nil {
		t.Fatalf("rewrap: %v", err)
	}
	if got := wrapVersionOf(t, moved); got != "v2" {
		t.Fatalf("wrapped by %q after the rewrap, want v2", got)
	}
	if strings.SplitN(old, ":", 6)[5] != strings.SplitN(moved, ":", 6)[5] {
		t.Fatal("the sealed value changed; only the wrapped key may")
	}
	if cipher.NeedsRewrap(moved) {
		t.Fatal("a rewrapped value must not need another rewrap")
	}

	// Now the old version can be disabled: the moved value still opens,
	// the one left behind does not.
	provider.disabled["v1"] = true
	if plain, err := cipher.DecryptFromStorage(ctx, moved); err != nil || plain != " the password " {
		t.Fatalf("moved value after disabling v1: %q, %v", plain, err)
	}
	// Asked without the cache, which may still hold the key it unwrapped above.
	uncached := NewSecretCipher("test-key")
	uncached.UseKEKProvider(provider)
	if _, err := uncached.DecryptFromStorage(ctx, old); err == nil {
		t.Fatal("a value left on the disabled version must not open")
	}
}

func TestNeedsRewrapLeavesOtherValuesAlone(t *testing.T) {
	ctx := context.Background()
	cipher := NewSecretCipher("test-key")

	// The local provider has no key versions.
	local, err := cipher.EncryptForStorage(ctx, "value", SecretClassShared)
	if err != nil {
		t.Fatal(err)
	}
	if cipher.NeedsRewrap(local) {
		t.Fatal("a local value under the local provider needs no rewrap")
	}

	provider := &versionedKEKProvider{current: "v2", disabled: map[string]bool{}}
	cipher.UseKEKProvider(provider)
	for name, value := range map[string]string{
		"plaintext":         "value",
		"legacy":            "enc:v1:AAAA",
		"personal":          "enc:v2:personal:owner:AAAA:AAAA",
		"personal, same id": "enc:v2:personal:akv:AAAA:AAAA",
		"damaged wrap":      "enc:v2:shared:akv:not base64!:AAAA",
		"unreadable wrap":   "enc:v2:shared:akv:" + base64.StdEncoding.EncodeToString([]byte("not json")) + ":AAAA",
	} {
		if cipher.NeedsRewrap(value) {
			t.Errorf("%s: must not ask for a rewrap", name)
		}
	}
}

func TestAzureKEKTellsKeyVersionsApart(t *testing.T) {
	const vault = "https://vault.example.net"
	wrap := func(kid string) []byte {
		raw, err := json.Marshal(azureWrappedDEK{KID: kid, Ciphertext: []byte{1, 2, 3}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	provider := &azureKeyVaultKEK{vaultURL: vault, keyName: "kek"}
	if !provider.WrappedByCurrentKey(wrap(vault + "/keys/kek/1111")) {
		t.Fatal("before the current version is known nothing may count as old")
	}
	provider.currentKID = vault + "/keys/kek/2222"
	for name, test := range map[string]struct {
		wrapped []byte
		current bool
	}{
		"current version":            {wrap(vault + "/keys/kek/2222"), true},
		"current, other letter case": {wrap("https://VAULT.example.net/keys/kek/2222"), true},
		"older version":              {wrap(vault + "/keys/kek/1111"), false},
		"no key id":                  {wrap(""), true},
		"not a wrap":                 {[]byte("garbage"), true},
	} {
		if got := provider.WrappedByCurrentKey(test.wrapped); got != test.current {
			t.Errorf("%s: current = %t, want %t", name, got, test.current)
		}
	}
	// The cache in front of the provider passes the question on.
	cached := NewCachingKEKProvider(provider, time.Minute)
	checker, ok := cached.(keyVersionChecker)
	if !ok {
		t.Fatal("the caching provider must answer the key version question")
	}
	if checker.WrappedByCurrentKey(wrap(vault + "/keys/kek/1111")) {
		t.Fatal("the caching provider must report an older version as old")
	}
}

// The startup migration moves rows to the current key version. Runs only
// when VERIFY_DATABASE_URL is set.
func TestStartupMigrationMovesRowsToTheCurrentKeyVersion(t *testing.T) {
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
	cleanup := func() { _, _ = pool.Exec(ctx, `delete from resources where id like 'kekver-%'`) }
	cleanup()
	t.Cleanup(cleanup)

	provider := &versionedKEKProvider{current: "v1", disabled: map[string]bool{}}
	cipher := NewSecretCipher("test-key")
	cipher.UseKEKProvider(provider)

	store := func(id string, value string, personal bool) {
		t.Helper()
		if _, err := pool.Exec(ctx, `insert into resources (id, name, type, personal, owner_user_id) values ($1, $1, 'password', $2, 'kekver-owner')`, id, personal); err != nil {
			t.Fatalf("insert %s: %v", id, err)
		}
		if _, err := pool.Exec(ctx, `insert into resource_secrets (resource_id, secret_mode, secret_value) values ($1, 'inline', $2)`, id, value); err != nil {
			t.Fatalf("insert secret %s: %v", id, err)
		}
	}
	read := func(id string) string {
		t.Helper()
		var value string
		if err := pool.QueryRow(ctx, `select secret_value from resource_secrets where resource_id = $1`, id).Scan(&value); err != nil {
			t.Fatalf("read %s: %v", id, err)
		}
		return value
	}

	oldValue, err := cipher.EncryptForStorage(ctx, "old secret", SecretClassShared)
	if err != nil {
		t.Fatal(err)
	}
	store("kekver-old", oldValue, false)
	const personalValue = "enc:v2:personal:owner:AAAA:AAAA"
	store("kekver-personal", personalValue, true)

	provider.current = "v2"
	newValue, err := cipher.EncryptForStorage(ctx, "new secret", SecretClassShared)
	if err != nil {
		t.Fatal(err)
	}
	store("kekver-new", newValue, false)

	repo := NewRepository(pool)
	if err := repo.UpgradeSecretEncryption(ctx, cipher, nil); err != nil {
		t.Fatalf("startup migration: %v", err)
	}

	moved := read("kekver-old")
	if got := wrapVersionOf(t, moved); got != "v2" {
		t.Fatalf("the old row is wrapped by %q after the migration, want v2", got)
	}
	if read("kekver-new") != newValue {
		t.Fatal("a row already on the current version was rewritten")
	}
	if read("kekver-personal") != personalValue {
		t.Fatal("a personal row was touched")
	}

	// With every row moved, the old version can go.
	provider.disabled["v1"] = true
	if plain, err := cipher.DecryptFromStorage(ctx, moved); err != nil || plain != "old secret" {
		t.Fatalf("moved row after disabling v1: %q, %v", plain, err)
	}
	// A second start finds nothing to do.
	if err := repo.UpgradeSecretEncryption(ctx, cipher, nil); err != nil {
		t.Fatalf("second startup migration: %v", err)
	}
	if read("kekver-old") != moved {
		t.Fatal("a second start rewrote a row that was already current")
	}
}
