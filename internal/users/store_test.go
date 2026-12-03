// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package users

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func newUser(name string, role Role) NewUser {
	return NewUser{Username: name, Name: strings.ToUpper(name[:1]) + name[1:], Role: role, Password: "temporary-passphrase", MustChangePassword: true}
}

func TestStorePersistsAndIgnoresCase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lookups", "users.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.BuiltinAdmin = "admin"
	u, err := s.Create(context.Background(), NewUser{Username: " JDoe ", Name: "Jane Doe", Email: "jdoe@example.com", Role: Analyst, Password: "first-password-chosen", MustChangePassword: true})
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "jdoe" || u.Source != SourceLocal || !u.MustChangePassword || u.Created.IsZero() {
		t.Errorf("created %+v", u)
	}
	if _, err := s.Create(context.Background(), newUser("JDOE", Viewer)); !errors.Is(err, ErrExists) {
		t.Errorf("same name, other case: %v", err)
	}
	if _, err := s.Create(context.Background(), newUser("Admin", Viewer)); !errors.Is(err, ErrReserved) {
		t.Errorf("built-in admin's name: %v", err)
	}
	for _, bad := range []string{"", "-x", "has space", "a/b", "x!y", strings.Repeat("a", 65)} {
		in := newUser("x", Viewer)
		in.Username = bad
		if _, err := s.Create(context.Background(), in); err == nil {
			t.Errorf("username %q accepted", bad)
		}
	}
	if _, err := s.Create(context.Background(), NewUser{Username: "short", Role: Viewer, Password: "fourteen-chars"}); err == nil || !strings.Contains(err.Error(), "at least 15") {
		t.Errorf("short password: %v", err)
	}
	if _, err := s.Create(context.Background(), NewUser{Username: "mail", Role: Viewer, Password: "long-enough", Email: "not an email"}); err == nil {
		t.Error("bad email accepted")
	}
	if !s.CheckPassword("JDOE", "first-password-chosen") || s.CheckPassword("jdoe", "wrong-password") || s.CheckPassword("nobody", "first-password-chosen") {
		t.Error("password checks")
	}
	s.RecordSignIn(context.Background(), "jdoe")
	s.RecordBuiltinSignIn(context.Background())

	// The file is written owner-only, and holds the hash but never the password.
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v %v", fi.Mode(), err)
		}
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "first-password-chosen") || !strings.Contains(string(raw), `"password_hash": "$2a$`) {
		t.Errorf("file = %s", raw)
	}
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := again.Get("JDoe")
	if !ok || got.Name != "Jane Doe" || got.Role != Analyst || got.LastSignIn == nil || again.BuiltinLastSignIn() == nil {
		t.Errorf("reloaded %+v %v", got, ok)
	}
	if !again.CheckPassword("jdoe", "first-password-chosen") {
		t.Error("password lost on reload")
	}
	// A damaged file is an error, not an empty list that would overwrite it.
	os.WriteFile(path, []byte("{not json"), 0o600)
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Errorf("damaged file: %v", err)
	}
}

func TestStoreLastAdminGuard(t *testing.T) {
	s := NewMemory() // no built-in admin, so local admins are all there is
	s.Create(context.Background(), newUser("ann", Admin))
	s.Create(context.Background(), newUser("ben", Analyst))
	// A tenant's admin cannot manage the install, so ann is still the
	// last admin; and the tenant's last admin may go.
	ta := newUser("tad", Admin)
	ta.Tenant = "acme"
	if _, err := s.Create(context.Background(), ta); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Delete(context.Background(), "tad@acme"); err != nil {
		t.Errorf("delete a tenant's last admin: %v", err)
	}
	s.Create(context.Background(), ta)
	viewer, off := Viewer, true
	if _, err := s.Update(context.Background(), "ann", Change{Role: &viewer}); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("demote last admin: %v", err)
	}
	if _, err := s.Update(context.Background(), "ann", Change{Disabled: &off}); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disable last admin: %v", err)
	}
	if _, err := s.Delete(context.Background(), "ann"); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("delete last admin: %v", err)
	}
	admin := Admin
	if _, err := s.Update(context.Background(), "ben", Change{Role: &admin}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Delete(context.Background(), "ann"); err != nil {
		t.Errorf("delete with another admin left: %v", err)
	}
	// The built-in admin always counts.
	s.BuiltinAdmin = "admin"
	if _, err := s.Update(context.Background(), "ben", Change{Disabled: &off}); err != nil {
		t.Errorf("built-in admin should count: %v", err)
	}
}

func TestStoreDirectoryUsers(t *testing.T) {
	s := NewMemory()
	s.Now = func() time.Time { return time.Date(2026, 10, 12, 9, 0, 0, 0, time.UTC) }
	u, err := s.SeeDirectoryUser(context.Background(), DirectoryUser{Username: "Bob", DN: "CN=Bob,DC=x", Name: "Bob A", Role: Analyst})
	if err != nil || u.Username != "bob" || u.Source != SourceDirectory || u.LastSignIn == nil {
		t.Fatalf("first sign-in %+v %v", u, err)
	}
	// Role and details follow the directory at each sign-in.
	u, _ = s.SeeDirectoryUser(context.Background(), DirectoryUser{Username: "bob", DN: "CN=Bob,DC=x", Name: "Bob B", Role: Viewer})
	if u.Role != Viewer || u.Name != "Bob B" {
		t.Errorf("second sign-in %+v", u)
	}
	// Only disabling is allowed here.
	admin, off := Admin, true
	if _, err := s.Update(context.Background(), "bob", Change{Role: &admin}); !errors.Is(err, ErrManaged) {
		t.Errorf("role change on a directory user: %v", err)
	}
	if _, err := s.SetPassword(context.Background(), "bob", "new-password-chosen", false); !errors.Is(err, ErrManaged) {
		t.Errorf("password on a directory user: %v", err)
	}
	if u, err := s.Update(context.Background(), "bob", Change{Disabled: &off}); err != nil || !u.Disabled {
		t.Errorf("disable %+v %v", u, err)
	}
	// A disabled directory user stays disabled at sign-in.
	if u, _ := s.SeeDirectoryUser(context.Background(), DirectoryUser{Username: "bob", Role: Admin}); !u.Disabled || u.Role != Viewer {
		t.Errorf("disabled sign-in %+v", u)
	}
	// A local user's name cannot be taken over from the directory.
	s.Create(context.Background(), newUser("carol", Viewer))
	if _, err := s.SeeDirectoryUser(context.Background(), DirectoryUser{Username: "carol", Role: Admin}); !errors.Is(err, ErrExists) {
		t.Errorf("takeover of a local name: %v", err)
	}
}

// Generated passwords are 16 characters from the alphabet in groups of
// four, and every character of the alphabet comes up.
func TestGeneratePasswordFormat(t *testing.T) {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	format := regexp.MustCompile(`^[` + alphabet + `]{4}(-[` + alphabet + `]{4}){3}$`)
	seen := map[rune]int{}
	for i := 0; i < 2000; i++ {
		p := GeneratePassword()
		if !format.MatchString(p) {
			t.Fatalf("generated %q", p)
		}
		for _, r := range strings.ReplaceAll(p, "-", "") {
			seen[r]++
		}
	}
	for _, r := range alphabet {
		if seen[r] == 0 {
			t.Errorf("%q never came up in 2000 passwords", r)
		}
	}
	if len(seen) != len(alphabet) {
		t.Errorf("%d characters came up, want %d", len(seen), len(alphabet))
	}
}

func TestPasswordsAndRoles(t *testing.T) {
	p := GeneratePassword()
	if len(p) != 19 || strings.Count(p, "-") != 3 || GeneratePassword() == p {
		t.Errorf("generated %q", p)
	}
	if _, err := HashPassword(strings.Repeat("x", MaxPasswordLength+1)); err == nil {
		t.Error("an overlong password accepted")
	}
	if !Admin.AtLeast(Analyst) || Viewer.AtLeast(Analyst) || Role("root").AtLeast(Viewer) {
		t.Error("role ranks")
	}
	if Highest(Viewer, Admin, Analyst) != Admin || Highest() != "" {
		t.Error("highest")
	}
	var roles []RoleInfo
	b, _ := json.Marshal(RoleInfos)
	json.Unmarshal(b, &roles)
	if len(roles) != 3 || roles[0].ID != Viewer {
		t.Errorf("role infos %s", b)
	}
}

// Hold is taken around the changes made on the Users page and to
// passwords, and an error from it refuses them; sign-ins are not held.
func TestHoldRefusesChanges(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := s.Create(ctx, newUser("ann", Admin)); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("moving")
	held := 0
	s.Hold = func() (func(), error) {
		held++
		return nil, refused
	}
	role := Viewer
	for what, err := range map[string]error{
		"create":   func() error { _, err := s.Create(ctx, newUser("bob", Viewer)); return err }(),
		"update":   func() error { _, err := s.Update(ctx, "ann", Change{Role: &role}); return err }(),
		"password": func() error { _, err := s.SetPassword(ctx, "ann", "another-passphrase-1", false); return err }(),
		"delete":   func() error { _, err := s.Delete(ctx, "ann"); return err }(),
	} {
		if !errors.Is(err, refused) {
			t.Errorf("%s: %v", what, err)
		}
	}
	s.RecordSignIn(ctx, "ann")
	if u, _ := s.Get("ann"); held != 4 || u.LastSignIn == nil || u.Role != Admin {
		t.Errorf("held %d times; ann %+v", held, u)
	}

	d, err := OpenDirectory(filepath.Join(t.TempDir(), "directory.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	d.Hold = s.Hold
	if err := d.Save(ctx, Preset(TypeActiveDirectory)); !errors.Is(err, refused) {
		t.Errorf("directory: %v", err)
	}
}

// The changes the directory recheck makes to a directory user are held
// like the changes made on the Users page.
func TestHoldRefusesDirectoryChanges(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := s.SeeDirectoryUser(ctx, DirectoryUser{Username: "bob", Role: Viewer}); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("moving")
	held := 0
	s.Hold = func() (func(), error) {
		held++
		return nil, refused
	}
	if _, _, err := s.RefreshDirectoryUser(ctx, "bob", DirectoryUser{Username: "bob", Role: Admin}); !errors.Is(err, refused) {
		t.Errorf("refresh: %v", err)
	}
	if _, _, err := s.RefuseDirectoryUser(ctx, "bob", "gone"); !errors.Is(err, refused) {
		t.Errorf("refuse: %v", err)
	}
	if u, _ := s.Get("bob"); held != 2 || u.Role != Viewer || u.Refused != "" {
		t.Errorf("held %d times; bob %+v", held, u)
	}
}

// A tenant's users are kept as name@tenant, so a tenant's admin can
// neither take nor find out about a name of the provider's or of another
// tenant; the provider's users cannot take a name shaped like theirs.
func TestTenantUsernames(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"ada", "ada@acme"}, {" Ada ", "ada@acme"}, {"ada@acme", "ada@acme"}, {"ADA@ACME", "ada@acme"},
		{"ada@beta", ""}, {"ada@corp.com", ""}, {"@acme", ""}, {"", ""}, {strings.Repeat("a", 60), ""},
	} {
		got, err := TenantUsername(c.in, "acme")
		if got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("TenantUsername(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	ctx := context.Background()
	s := NewMemory()
	if _, err := s.Create(ctx, newUser("alice", Admin)); err != nil {
		t.Fatal(err)
	}
	ada := newUser("alice", Admin)
	ada.Tenant = "acme"
	if u, err := s.Create(ctx, ada); err != nil || u.Username != "alice@acme" || u.Tenant != "acme" {
		t.Fatalf("acme's alice: %+v %v", u, err)
	}
	ada.Tenant = "beta"
	if u, err := s.Create(ctx, ada); err != nil || u.Username != "alice@beta" {
		t.Fatalf("beta's alice: %+v %v", u, err)
	}
	for _, name := range []string{"bob@acme", "bob@zeta", "bob@default"} {
		if _, err := s.Create(ctx, newUser(name, Viewer)); !errors.Is(err, ErrTenantSuffix) {
			t.Errorf("provider user %s: %v", name, err)
		}
		if _, err := s.SeeSSOUser(ctx, SSOUser{Username: name, Subject: "s-" + name, Role: Viewer}, true); !errors.Is(err, ErrTenantSuffix) {
			t.Errorf("sso user %s: %v", name, err)
		}
		if _, err := s.SeeDirectoryUser(ctx, DirectoryUser{Username: name, Role: Viewer}); !errors.Is(err, ErrTenantSuffix) {
			t.Errorf("directory user %s: %v", name, err)
		}
		if _, err := s.Provision(ctx, Provisioned{Username: name, Active: true}); !errors.Is(err, ErrTenantSuffix) {
			t.Errorf("provisioned user %s: %v", name, err)
		}
	}
	for _, name := range []string{"bob@corp.com", "b@x.io", "carol"} {
		if _, err := s.Create(ctx, newUser(name, Viewer)); err != nil {
			t.Errorf("provider user %s: %v", name, err)
		}
	}
}
