package preset

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Purpose: Check malformed files and unsuccessful edits never silently publish a preset.
// Inputs: A temporary bank catalog, malformed vectors and failed filesystem operations.
// Outputs: Fails on invalid preset acceptance or a partial write.
func TestCatalogFailures(t *testing.T) {
	defaults, err := DefaultCommunityPresets()
	if err != nil {
		t.Fatal(err)
	}
	p := defaults[0]
	m := p.Metadata
	root := t.TempDir()
	cat := NewCatalog(root)
	mustFail := func(err error) {
		t.Helper()
		if err == nil {
			t.Fatal("expected catalog failure")
		}
	}
	_, err = cat.Get("../bad", m.PaymentMethod, m.Version)
	mustFail(err)
	_, err = cat.Edit("../escape", m.PaymentMethod, m.Version, EditPatch{})
	mustFail(err)
	_, err = cat.Edit(m.Slug, m.PaymentMethod, m.Version, EditPatch{})
	mustFail(err)
	_, err = cat.Add(BankPreset{})
	mustFail(err)
	path, err := cat.Add(p)
	if err != nil {
		t.Fatal(err)
	}
	_, err = cat.Edit(m.Slug, m.PaymentMethod, m.Version, EditPatch{Status: new("unknown"), LatestChanges: "test"})
	mustFail(err)
	check := func() {
		t.Helper()
		_, err := cat.Get(m.Slug, m.PaymentMethod, m.Version)
		mustFail(err)
		mustFail(cat.VerifyAll())
	}
	for _, raw := range []string{"[", "{}"} {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		check()
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(path+".missing", path); err != nil {
		t.Fatal(err)
	}
	check()
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = cat.Get(m.Slug, m.PaymentMethod, m.Version)
	mustFail(err)
	mustFail(writePresetAtomically(path, p))
	_, err = NewCatalog(filepath.Join(root, "\x00")).List(ListFilter{})
	mustFail(err)
	_, err = SeedDefaultPresets(NewCatalog(filepath.Join(root, "\x00")))
	mustFail(err)
	_, err = ScaffoldPreset(ScaffoldRequest{ServicePath: "../invalid"})
	mustFail(err)
	vec := p.BundledVectors[0]
	vec.Leg = "absent"
	mustFail(verifySingleVector(p, vec))
	p.BundledVectors[0].Headers = map[string]string{"test": "original"}
	safe := SanitizeForOSSExport(p)
	safe.BundledVectors[0].Headers["test"] = "changed"
	if p.BundledVectors[0].Headers["test"] != "original" {
		t.Fatal("aliased headers")
	}
	p.BundledVectors[0].Signature = "broken"
	raw, err := MarshalYAML(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "bad.yaml"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	mustFail(cat.VerifyAll())
	leg, _ := p.LegByName(p.BundledVectors[0].Leg)
	leg.Algorithm = "unknown"
	if err = verifySingleVector(p, p.BundledVectors[0]); !errors.Is(err, ErrVectorVerificationFailed) {
		t.Fatalf("unknown algorithm: %v", err)
	}
}

// Purpose: Check catalog publication aborts on serialization and temporary file failures.
// Inputs: A verified preset and failures before atomic rename.
// Outputs: Fails if a broken write publishes content or leaves temporary files.
func TestFailedPublication(t *testing.T) {
	c := NewCatalog(t.TempDir())
	p, err := DefaultCommunityPresets()
	if err != nil {
		t.Fatal(err)
	}
	first := p[0]
	path, err := c.Add(first)
	if err != nil {
		t.Fatal(err)
	}
	fail := errors.New("unavailable")
	reject := func(BankPreset) ([]byte, error) { return nil, fail }
	if _, err := presetDigest(first, reject); !errors.Is(err, fail) {
		t.Fatal(err)
	}
	if err := writeCatalogFile(path, first, reject, os.CreateTemp); !errors.Is(err, fail) {
		t.Fatal(err)
	}
	if err := writeCatalogFile(path, first, MarshalYAML, func(string, string) (*os.File, error) { return nil, fail }); !errors.Is(err, fail) {
		t.Fatal(err)
	}
	bad := first
	bad.Metadata.Status = "unknown"
	if _, err := c.Add(bad); err == nil {
		t.Fatal("invalid preset accepted")
	}
	bad.Metadata.Slug = "../escape"
	if _, err := c.Add(bad); err == nil {
		t.Fatal("invalid path accepted")
	}
	failWrite := func(string, BankPreset) error { return fail }
	m := first.Metadata
	if _, err := c.edit(m.Slug, m.PaymentMethod, m.Version, EditPatch{LatestChanges: "test"}, failWrite); !errors.Is(err, fail) {
		t.Fatal(err)
	}
	if _, err := seedCatalog(c, func() ([]BankPreset, error) { return nil, fail }); !errors.Is(err, fail) {
		t.Fatal(err)
	}
	if _, err := buildCommunityPresets([]ScaffoldRequest{{ServicePath: "../bad"}}); err == nil {
		t.Fatal("invalid scaffold accepted")
	}
	if _, err := scaffold(ScaffoldRequest{ServicePath: "/valid"}, ""); err == nil {
		t.Fatal("missing synthetic secret accepted")
	}
	for _, step := range []string{"write", "chmod"} {
		t.Run(step, func(t *testing.T) {
			err := writeCatalogFile(path, first, MarshalYAML, func(dir, pattern string) (*os.File, error) {
				f, err := os.CreateTemp(dir, pattern)
				if err != nil {
					return nil, err
				}
				if step == "write" {
					err = f.Close()
				} else if step == "chmod" {
					err = os.Remove(f.Name())
				}
				return f, err
			})
			if err == nil {
				t.Fatal("expected publication error")
			}
			if got, err := c.Get(m.Slug, m.PaymentMethod, m.Version); err != nil || got.Metadata.LatestChanges != m.LatestChanges {
				t.Fatal("lost original")
			}
		})
	}
}
