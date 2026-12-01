package resources

import (
	"context"
	"errors"
	"testing"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/auth"
)

const hardeningTestKey = "verify-test-key-000000000000000000000000"

// A value in the storage format, typed by a client, must never be stored as it
// is: reveal would decrypt it. That would let anyone with a ciphertext copied
// from the database (a dump, a backup) read it through an object of their own.
func TestCreateRefusesSecretInStorageFormat(t *testing.T) {
	ctx := context.Background()
	cipher := NewSecretCipher(hardeningTestKey)
	someoneElsesSecret, err := cipher.EncryptForStorage(ctx, "the admin password", SecretClassShared)
	if err != nil {
		t.Fatalf("encrypt fixture: %v", err)
	}

	store := &fakeResourceStore{}
	service := &Service{repo: store, audit: fakeAuditLogger{}, cipher: cipher}
	user := auth.User{ID: "mallory", Name: "Mallory", Rights: []string{"passwords.create", "passwords.edit"}}

	for _, value := range []string{someoneElsesSecret, "  " + someoneElsesSecret + "\n", "enc:v1:AAAA", "enc:v2:shared:local:AAAA:BBBB"} {
		_, err := service.Create(ctx, user, CreateResourceInput{
			Name: "Mine", Type: TypeSharedSecret, Username: "x",
			SecretMode: SecretModeInline, SecretValue: value,
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("Create with secret %q: got %v, want invalid input", value, err)
		}
	}
	if len(store.created) != 0 {
		t.Fatalf("a storage-format secret reached the store: %+v", store.created)
	}
}

func TestUpdateRefusesSecretInStorageFormat(t *testing.T) {
	ctx := context.Background()
	cipher := NewSecretCipher(hardeningTestKey)
	someoneElsesSecret, _ := cipher.EncryptForStorage(ctx, "the admin password", SecretClassShared)
	own, _ := cipher.EncryptForStorage(ctx, "my own password", SecretClassShared)

	store := &fakeResourceStore{byID: map[string]Resource{
		"mine": {
			ID: "mine", Name: "Mine", Type: TypeSharedSecret, Category: "passwords",
			Owner: "Mallory", OwnerUserID: "mallory", Username: "x",
			Secret: Secret{Mode: SecretModeInline, Value: own},
		},
	}}
	service := &Service{repo: store, audit: fakeAuditLogger{}, cipher: cipher}
	user := auth.User{ID: "mallory", Name: "Mallory", Rights: []string{"passwords.create", "passwords.edit"}}

	_, err := service.Update(ctx, user, "mine", UpdateResourceInput{
		Name: "Mine", Type: TypeSharedSecret, Owner: "Mallory", Username: "x",
		SecretMode: SecretModeInline, SecretValue: someoneElsesSecret,
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("Update with a storage-format secret: got %v, want invalid input", err)
	}
	if len(store.updated) != 0 {
		t.Fatalf("a storage-format secret reached the store: %+v", store.updated)
	}
}

func TestRejectStoredFormSecretLeavesOrdinaryPasswordsAlone(t *testing.T) {
	for _, value := range []string{"", "hunter2", "encrypted", "enc:", "enc:v3:x", " leading space", "p@ss:enc:v2:"} {
		if err := rejectStoredFormSecret(value); err != nil {
			t.Errorf("rejectStoredFormSecret(%q) = %v, want nil", value, err)
		}
	}
}

func keyVaultCatalogObject(id string, reference string, allowedGroups []string, usable bool) Resource {
	return Resource{
		ID: id, Name: id, Type: TypeKeyVaultSecret, Category: "keyvault",
		SourceKind: SourceKindAzureKeyVault, Owner: "Platform", OwnerUserID: "platform-admin",
		AllowedGroups: allowedGroups, RevealAllowed: usable, CopyAllowed: usable,
		Secret: Secret{Mode: SecretModeExternal, Reference: reference},
	}
}

func TestExternalReferenceMustBeARevealableCatalogObject(t *testing.T) {
	ctx := context.Background()
	const shared = "https://vault.example.net/secrets/shared-db"
	const restricted = "https://vault.example.net/secrets/finance-root"
	const lockedDown = "https://vault.example.net/secrets/no-reveal"
	store := &fakeResourceStore{managed: []Resource{
		keyVaultCatalogObject("kv-shared", shared, nil, true),
		keyVaultCatalogObject("kv-finance", restricted, []string{"finance"}, true),
		keyVaultCatalogObject("kv-locked", lockedDown, nil, false),
	}}
	service := &Service{repo: store}

	withVaultRight := auth.User{ID: "dana", Rights: []string{"connections.create", "passwords.create", "keyvault.read"}}
	withoutVaultRight := auth.User{ID: "eve", Rights: []string{"connections.create", "passwords.create"}}
	admin := auth.User{ID: "root", IsAdmin: true}

	connection := func(reference string, linked string) CreateResourceInput {
		return CreateResourceInput{
			Name: "DB host", Type: TypeRDP, TargetHost: "db.example.net",
			SecretMode: SecretModeExternal, SecretReference: reference, LinkedSecretRef: linked,
		}
	}

	cases := []struct {
		name    string
		user    auth.User
		input   CreateResourceInput
		allowed bool
	}{
		{"catalog object the user may reveal", withVaultRight, connection(shared, ""), true},
		{"one version of that secret", withVaultRight, connection(shared+"/0123456789abcdef", ""), true},
		{"trailing slash and other case", withVaultRight, connection("https://Vault.Example.net/secrets/Shared-DB/", ""), true},
		{"catalog object shared with another group", withVaultRight, connection(restricted, ""), false},
		{"catalog object that does not allow reveal", withVaultRight, connection(lockedDown, ""), false},
		{"secret that is not in the catalog", withVaultRight, connection("https://vault.example.net/secrets/unlisted", ""), false},
		{"name that only starts like a catalog secret", withVaultRight, connection(shared+"-prod", ""), false},
		{"the same through the linked reference", withVaultRight, connection("", restricted), false},
		{"user without any Key Vault right", withoutVaultRight, connection(shared, ""), false},
		{"free-text pointer reads nothing", withoutVaultRight, connection("secret://ssh/bastion", ""), true},
		{"administrator may reference anything", admin, connection("https://vault.example.net/secrets/unlisted", ""), true},
		{"inline secrets are not affected", withoutVaultRight, CreateResourceInput{Type: TypeRDP, SecretMode: SecretModeInline, SecretReference: restricted}, true},
	}
	for _, tc := range cases {
		err := service.checkExternalReference(ctx, tc.user, tc.input, nil)
		if tc.allowed && err != nil {
			t.Errorf("%s: refused with %v", tc.name, err)
		}
		if !tc.allowed && !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: got %v, want invalid input", tc.name, err)
		}
	}
}

// An object that already carries a reference keeps working when someone edits
// its description, whoever set the reference up; changing the reference is
// what falls under the rule.
func TestExternalReferenceAlreadyOnTheObjectIsLeftAlone(t *testing.T) {
	ctx := context.Background()
	const before = "https://vault.example.net/secrets/set-up-by-an-admin"
	service := &Service{repo: &fakeResourceStore{}}
	editor := auth.User{ID: "eve", Rights: []string{"connections.edit"}}
	existing := Resource{ID: "c1", Type: TypeRDP, Secret: Secret{Mode: SecretModeExternal, Reference: before}}

	unchanged := CreateResourceInput{Type: TypeRDP, SecretMode: SecretModeExternal, SecretReference: before + "/"}
	if err := service.checkExternalReference(ctx, editor, unchanged, &existing); err != nil {
		t.Fatalf("an unchanged reference was refused: %v", err)
	}
	changed := CreateResourceInput{Type: TypeRDP, SecretMode: SecretModeExternal, SecretReference: "https://vault.example.net/secrets/another"}
	if err := service.checkExternalReference(ctx, editor, changed, &existing); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("a changed reference: got %v, want invalid input", err)
	}
}

func TestUpdateCannotTurnAnObjectIntoAKeyVaultObject(t *testing.T) {
	ctx := context.Background()
	store := &fakeResourceStore{byID: map[string]Resource{
		"mine": {
			ID: "mine", Name: "Mine", Type: TypeSharedSecret, Category: "passwords",
			Owner: "Mallory", OwnerUserID: "mallory", Username: "x",
			Secret: Secret{Mode: SecretModeInline},
		},
	}}
	service := &Service{repo: store, audit: fakeAuditLogger{}, cipher: NewSecretCipher(hardeningTestKey)}
	for _, user := range []auth.User{
		{ID: "mallory", Name: "Mallory", Rights: []string{"passwords.edit", "keyvault.write", "keyvault.edit"}},
		{ID: "root", Name: "Root", IsAdmin: true},
	} {
		_, err := service.Update(ctx, user, "mine", UpdateResourceInput{
			Name: "Mine", Type: TypeKeyVaultSecret, Owner: "Mallory",
			VaultName: "vault", ObjectName: "finance-root",
			SecretMode: SecretModeExternal, SecretReference: "https://vault.example.net/secrets/finance-root",
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("user %s: retyping into a Key Vault object: got %v, want invalid input", user.ID, err)
		}
	}
	if len(store.updated) != 0 {
		t.Fatalf("a retyped object reached the store: %+v", store.updated)
	}
}

func TestValidateInputChecksConnectionFields(t *testing.T) {
	base := func() CreateResourceInput {
		return CreateResourceInput{
			Name: "Host", Owner: "Platform", Type: TypeRDP, TargetHost: "server.example.com",
			SecretMode: SecretModePrompt,
		}
	}
	port := func(n int) *int { return &n }

	accepted := []func(*CreateResourceInput){
		func(in *CreateResourceInput) {},
		func(in *CreateResourceInput) { in.TargetHost = "10.0.0.5" },
		func(in *CreateResourceInput) { in.TargetHost = "[fe80::1]" },
		func(in *CreateResourceInput) { in.TargetHost = "příklad.example" },
		func(in *CreateResourceInput) { in.Type = TypeSSH; in.TargetHost = "deploy@build.example" },
		func(in *CreateResourceInput) { in.Username = `CORP\john`; in.ConnectionDomain = "CORP" },
		func(in *CreateResourceInput) { in.Username = "John Smith" },
		func(in *CreateResourceInput) {
			in.Username = "john@corp.example"
			in.ConnectionGatewayHost = "gw.example.com"
		},
		func(in *CreateResourceInput) { in.TargetPort = port(3390) },
	}
	for index, mutate := range accepted {
		input := base()
		mutate(&input)
		if err := validateInput(normalizeInput(input)); err != nil {
			t.Errorf("accepted case %d (%+v): %v", index, input, err)
		}
	}

	refused := []func(*CreateResourceInput){
		func(in *CreateResourceInput) { in.Type = TypeSSH; in.TargetHost = "x & calc" },
		func(in *CreateResourceInput) { in.TargetHost = "-oProxyCommand=calc" },
		func(in *CreateResourceInput) { in.TargetHost = "host\r\nredirectdrives:i:1" },
		func(in *CreateResourceInput) { in.TargetHost = "%COMSPEC%" },
		func(in *CreateResourceInput) { in.ConnectionGatewayHost = "gw\nfull address:s:evil" },
		func(in *CreateResourceInput) { in.Username = "john\r\ndrivestoredirect:s:*" },
		func(in *CreateResourceInput) { in.Username = "-l root" },
		func(in *CreateResourceInput) { in.ConnectionDomain = "CORP\nx:i:1" },
		func(in *CreateResourceInput) { in.TargetPort = port(0) },
		func(in *CreateResourceInput) { in.TargetPort = port(70000) },
	}
	for index, mutate := range refused {
		input := base()
		mutate(&input)
		if err := validateInput(normalizeInput(input)); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("refused case %d (%+v): got %v, want invalid input", index, input, err)
		}
	}
}

func TestValidateInputAcceptsOnlyWebAddressesForPortals(t *testing.T) {
	portal := func(target string) CreateResourceInput {
		return CreateResourceInput{
			Name: "Portal", Owner: "Platform", Type: TypeWebPortal, TargetURL: target,
			Username: "u", SecretMode: SecretModeNone,
		}
	}
	for _, target := range []string{"https://portal.example.com/login", "http://intranet.example/", "portal.example.com"} {
		if err := validateInput(normalizeInput(portal(target))); err != nil {
			t.Errorf("portal address %q refused: %v", target, err)
		}
	}
	for _, target := range []string{"javascript://x/%0aalert(1)", "file://server/share/run.exe", "ms-msdt://x/y", "ftp://files.example.com/"} {
		if err := validateInput(normalizeInput(portal(target))); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("portal address %q: got %v, want invalid input", target, err)
		}
	}
}
