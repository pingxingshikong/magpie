package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yetone/magpie/internal/desktopdir"
)

type testAsarEntry struct {
	Size      int    `json:"size"`
	Offset    string `json:"offset"`
	Integrity struct {
		Algorithm string   `json:"algorithm"`
		Hash      string   `json:"hash"`
		BlockSize int      `json:"blockSize"`
		Blocks    []string `json:"blocks"`
	} `json:"integrity"`
}

func testDesktopChunk() []byte {
	return bytes.Join([][]byte{
		[]byte(`...a.type==="3p"&&{disableClaudeAiConnectors:!0},`),
		[]byte(`function az(e,t="turns a simulator feature on without its rollout flag"){return!1}`),
		[]byte(`function kL(){return iri()?Y("3990395613"):!1}`),
		bytes.Repeat([]byte("x"), 32),
	}, []byte("\n"))
}

func testAsar(t *testing.T, path string, chunk []byte) {
	t.Helper()
	var entry testAsarEntry
	entry.Size = len(chunk)
	entry.Offset = "0"
	entry.Integrity.Algorithm = "SHA256"
	entry.Integrity.BlockSize = 16
	entry.Integrity.Hash = testHash(chunk)
	payload := append([]byte(nil), chunk...)
	for len(payload) > 0 {
		n := min(len(payload), entry.Integrity.BlockSize)
		entry.Integrity.Blocks = append(entry.Integrity.Blocks, testHash(payload[:n]))
		payload = payload[n:]
	}
	header, err := json.Marshal(map[string]any{"files": map[string]any{
		".vite": map[string]any{"files": map[string]any{
			"build": map[string]any{"files": map[string]any{
				"index.chunk-test.js": entry,
			}},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	for _, n := range []uint32{4, uint32(len(header)) + 8, uint32(len(header)) + 4, uint32(len(header))} {
		if err := binary.Write(&b, binary.LittleEndian, n); err != nil {
			t.Fatal(err)
		}
	}
	b.Write(header)
	b.Write(chunk)
	desktopWrite(t, path, b.String())
}

func testHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func testDesktopBundle(t *testing.T, home string) string {
	t.Helper()
	bundle := filepath.Join(home, "Applications", "Claude.app")
	desktopWrite(t, filepath.Join(bundle, "Contents", "Info.plist"), fmt.Sprintf(`<key>CFBundleIdentifier</key><string>%s</string><key>CFBundleExecutable</key><string>Claude</string>`, claudeDesktopApp.id))
	desktopWrite(t, filepath.Join(bundle, "Contents", "MacOS", "Claude"), "executable")
	testAsar(t, filepath.Join(bundle, "Contents", "Resources", "app.asar"), testDesktopChunk())
	return bundle
}

func testDesktopPatchApp(t *testing.T, home string) string {
	t.Helper()
	bundle := testDesktopBundle(t, home)
	oldOS, oldApp, oldSign := desktopdir.OS, desktopClaudeApp, desktopCodesign
	oldFolders, oldSpotlight := appFolders, spotlightApps
	desktopdir.OS = "darwin"
	desktopClaudeApp = func() string { return bundle }
	desktopCodesign = func(string) error { return nil }
	appFolders = func() []string { return []string{filepath.Join(home, "Applications")} }
	spotlightApps = func(string) []string { return nil }
	t.Cleanup(func() {
		desktopdir.OS, desktopClaudeApp, desktopCodesign = oldOS, oldApp, oldSign
		appFolders, spotlightApps = oldFolders, oldSpotlight
	})
	return bundle
}

func TestClaudeDesktopPatchRestoresOfficialTools(t *testing.T) {
	home := t.TempDir()
	bundle := testDesktopPatchApp(t, home)
	asar := filepath.Join(bundle, "Contents", "Resources", "app.asar")
	original, _ := os.ReadFile(asar)

	if err := desktopPatchOfficialTools(bundle); err != nil {
		t.Fatal(err)
	}
	patched, _ := os.ReadFile(asar)
	if len(patched) != len(original) {
		t.Fatalf("ASAR size changed: %d -> %d", len(original), len(patched))
	}
	for _, want := range []string{
		`disableClaudeAiConnectors:!1`,
		`function az(e,t="turns a simulator feature on without its rollout flag"){return!0}`,
		`function kL(){return !0                      }`,
	} {
		if !bytes.Contains(patched, []byte(want)) {
			t.Errorf("patched ASAR lacks %q", want)
		}
	}
	if bytes.Equal(original, patched) {
		t.Fatal("ASAR unchanged")
	}
	if err := desktopPatchOfficialTools(bundle); err != nil {
		t.Fatalf("second patch: %v", err)
	}
	again, _ := os.ReadFile(asar)
	if !bytes.Equal(patched, again) {
		t.Fatal("second patch changed the ASAR")
	}
	if err := desktopRestoreOfficialTools(bundle); err != nil {
		t.Fatal(err)
	}
	restored, _ := os.ReadFile(asar)
	if !bytes.Equal(original, restored) {
		t.Fatal("restore did not return the original ASAR")
	}
}

func TestClaudeDesktopPatchRejectsChangedSignatures(t *testing.T) {
	home := t.TempDir()
	bundle := testDesktopPatchApp(t, home)
	chunk := bytes.Replace(testDesktopChunk(), []byte(`disableClaudeAiConnectors:!0`), []byte(`disableClaudeAiConnectors:!1`), 1)
	testAsar(t, filepath.Join(bundle, "Contents", "Resources", "app.asar"), chunk)
	if err := desktopPatchOfficialTools(bundle); err == nil || !strings.Contains(err.Error(), "connectors signature") {
		t.Fatalf("missing connector signature: %v", err)
	}
}

func TestClaudeDesktopLifecyclePatchesAndRestores(t *testing.T) {
	home, _ := desktopSandbox(t)
	bundle := testDesktopPatchApp(t, home)
	asar := filepath.Join(bundle, "Contents", "Resources", "app.asar")
	original, _ := os.ReadFile(asar)
	a := claudeDesktop(home)
	if err := a.Field("provider").Set(magpieID); err != nil {
		t.Fatal(err)
	}
	patched, _ := os.ReadFile(asar)
	if bytes.Equal(original, patched) {
		t.Fatal("switching on did not patch Claude")
	}
	if err := a.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := a.Field("provider").Set(""); err != nil {
		t.Fatal(err)
	}
	restored, _ := os.ReadFile(asar)
	if !bytes.Equal(original, restored) {
		t.Fatal("switching off did not restore Claude")
	}
}

func TestClaudeDesktopSyncRepatchesAfterUpdate(t *testing.T) {
	home, _ := desktopSandbox(t)
	bundle := testDesktopPatchApp(t, home)
	a := claudeDesktop(home)
	if err := a.Field("provider").Set(magpieID); err != nil {
		t.Fatal(err)
	}
	testAsar(t, filepath.Join(bundle, "Contents", "Resources", "app.asar"), testDesktopChunk())
	if err := a.Sync(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(bundle, "Contents", "Resources", "app.asar"))
	if !bytes.Contains(b, []byte(`disableClaudeAiConnectors:!1`)) {
		t.Fatal("updated Claude was not patched")
	}
}

func TestClaudeDesktopPatchRollsBackWhenSigningFails(t *testing.T) {
	home := t.TempDir()
	bundle := testDesktopPatchApp(t, home)
	asar := filepath.Join(bundle, "Contents", "Resources", "app.asar")
	original, _ := os.ReadFile(asar)
	calls := 0
	desktopCodesign = func(string) error {
		calls++
		if calls == 1 {
			return fmt.Errorf("signing failed")
		}
		return nil
	}
	if err := desktopPatchOfficialTools(bundle); err == nil {
		t.Fatal("patch succeeded despite signing failure")
	}
	restored, _ := os.ReadFile(asar)
	if !bytes.Equal(restored, original) {
		t.Fatal("signing failure did not roll the ASAR back")
	}
}

func TestClaudeDesktopPatchUpdateReplacesStaleBackup(t *testing.T) {
	home := t.TempDir()
	bundle := testDesktopPatchApp(t, home)
	asar := filepath.Join(bundle, "Contents", "Resources", "app.asar")
	if err := desktopPatchOfficialTools(bundle); err != nil {
		t.Fatal(err)
	}
	updated := bytes.Replace(testDesktopChunk(), bytes.Repeat([]byte("x"), 32), bytes.Repeat([]byte("y"), 32), 1)
	testAsar(t, asar, updated)
	if err := desktopPatchOfficialTools(bundle); err != nil {
		t.Fatal(err)
	}
	if err := desktopRestoreOfficialTools(bundle); err != nil {
		t.Fatal(err)
	}
	restored, _ := os.ReadFile(asar)
	if !bytes.Contains(restored, bytes.Repeat([]byte("y"), 32)) || bytes.Contains(restored, bytes.Repeat([]byte("x"), 32)) {
		t.Fatal("restore used the backup from before Claude's update")
	}
}
