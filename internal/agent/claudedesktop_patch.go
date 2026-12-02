package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yetone/magpie/internal/desktopdir"
	"github.com/yetone/magpie/internal/edit"
	"github.com/yetone/magpie/internal/proc"
)

// Claude Desktop's 3p deployment mode turns off the official connectors,
// Browser and simulators in its bundled JavaScript. These replacements are
// all byte-for-byte equal in length, so the ASAR's payload offsets stay put.
var desktopOfficialToolPatch = []struct {
	name string
	old  string
	new  string
}{
	{
		name: "connectors",
		old:  `a.type==="3p"&&{disableClaudeAiConnectors:!0}`,
		new:  `a.type==="3p"&&{disableClaudeAiConnectors:!1}`,
	},
	{
		name: "simulators",
		old:  `function az(e,t="turns a simulator feature on without its rollout flag"){return!1}`,
		new:  `function az(e,t="turns a simulator feature on without its rollout flag"){return!0}`,
	},
	{
		name: "browser",
		old:  `function kL(){return iri()?Y("3990395613"):!1}`,
		new:  `function kL(){return !0                      }`,
	},
}

const (
	desktopPatchVersion      = 1
	desktopPatchBackupSuffix = ".magpie.backup"
	desktopPatchMetaSuffix   = ".magpie.json"
)

var desktopCodesign = func(app string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b, err := proc.CommandContext(ctx, "codesign", "--force", "--sign", "-",
		"--preserve-metadata=entitlements,requirements,flags,runtime", app).CombinedOutput()
	if err != nil {
		return fmt.Errorf("codesign %s: %w: %s", app, err, strings.TrimSpace(string(b)))
	}
	return nil
}

type desktopAsarIntegrity struct {
	Algorithm string   `json:"algorithm"`
	Hash      string   `json:"hash"`
	BlockSize int      `json:"blockSize"`
	Blocks    []string `json:"blocks"`
}

type desktopAsarNode struct {
	Files      map[string]*desktopAsarNode `json:"files,omitempty"`
	Size       int                         `json:"size,omitempty"`
	Offset     string                      `json:"offset,omitempty"`
	Integrity  *desktopAsarIntegrity       `json:"integrity,omitempty"`
	Executable bool                        `json:"executable,omitempty"`
	Unpacked   bool                        `json:"unpacked,omitempty"`
	Link       string                      `json:"link,omitempty"`
}

type desktopAsar struct {
	root      *desktopAsarNode
	headerLen int
	dataStart int
}

type desktopPatchMetadata struct {
	Version          int    `json:"version"`
	OriginalSHA256   string `json:"originalAsarSha256"`
	PatchedSHA256    string `json:"patchedAsarSha256"`
	Entry            string `json:"entry"`
	OriginalChunkSHA string `json:"originalChunkSha256"`
	PatchedChunkSHA  string `json:"patchedChunkSha256"`
	Backup           string `json:"backup"`
}

func desktopAsarPath(app string) string {
	return filepath.Join(app, "Contents", "Resources", "app.asar")
}

func desktopPatchPaths(app string) (string, string, string) {
	asar := desktopAsarPath(app)
	return asar, asar + desktopPatchBackupSuffix, asar + desktopPatchMetaSuffix
}

func desktopPatchOfficialTools(app string) error {
	if app == "" {
		return errors.New("Claude Desktop (Claude.app) isn't installed")
	}
	path, backup, metadataPath := desktopPatchPaths(app)
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	currentSHA := desktopHash(b)
	meta, metaErr := desktopReadPatchMetadata(metadataPath)
	if metaErr == nil {
		switch currentSHA {
		case meta.PatchedSHA256:
			return nil
		case meta.OriginalSHA256:
			// Claude restored its clean archive. Replace the stale backup.
		default:
			if desktopArchiveHasOriginalGates(b) {
				// An update changes the archive's checksum. Its intact
				// official gates identify the clean archive to back up.
				break
			}
			return fmt.Errorf("%s: app.asar changed after magpie patched it; leaving it and %s untouched", path, backup)
		}
	} else if !errors.Is(metaErr, os.ErrNotExist) {
		return metaErr
	} else if desktopArchiveIsPatched(b) {
		return nil
	}
	// A Claude update replaces app.asar but can leave our sidecars behind.
	// The rollback image must always be the clean archive being patched now.
	original := append([]byte(nil), b...)

	archive, err := desktopParseAsar(b)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	var matches []*desktopAsarNode
	var names []string
	desktopWalkAsar(archive.root, "", func(name string, node *desktopAsarNode) {
		if desktopIndexChunk(name) {
			matches = append(matches, node)
			names = append(names, name)
		}
	})
	var patchedNode *desktopAsarNode
	var patchedName, originalChunkSHA string
	for i, node := range matches {
		chunk, err := archive.chunk(b, node)
		if err != nil {
			return fmt.Errorf("%s: %s: %w", path, names[i], err)
		}
		if !desktopHasAnySignature(chunk) {
			continue
		}
		if patchedNode != nil {
			return fmt.Errorf("%s: more than one index chunk contains the official tool gates", path)
		}
		originalChunkSHA = desktopHash(chunk)
		if err := desktopPatchChunk(chunk); err != nil {
			return fmt.Errorf("%s: %s: %w", path, names[i], err)
		}
		patchedNode, patchedName = node, names[i]
	}
	if patchedNode == nil {
		return fmt.Errorf("%s: no index chunk contains all three official tool gates", path)
	}
	chunk, _ := archive.chunk(b, patchedNode)
	if err := desktopSetIntegrity(patchedNode, chunk); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	newHeader, err := json.Marshal(archive.root)
	if err != nil {
		return err
	}
	if len(newHeader) != archive.headerLen {
		return fmt.Errorf("%s: ASAR header length changed (%d -> %d)", path, archive.headerLen, len(newHeader))
	}
	copy(b[16:16+archive.headerLen], newHeader)

	if err := edit.WriteAtomic(backup, original); err != nil {
		return err
	}

	meta = desktopPatchMetadata{
		Version: desktopPatchVersion, OriginalSHA256: desktopHash(original),
		PatchedSHA256: desktopHash(b), Entry: patchedName,
		OriginalChunkSHA: originalChunkSHA, PatchedChunkSHA: desktopHash(chunk), Backup: backup,
	}
	metaBytes, _ := json.MarshalIndent(meta, "", "  ")
	if err := edit.WriteAtomic(metadataPath, append(metaBytes, '\n')); err != nil {
		return err
	}
	return desktopWriteAndSign(app, path, b, original)
}

func desktopRestoreOfficialTools(app string) error {
	path, backup, metadataPath := desktopPatchPaths(app)
	meta, err := desktopReadPatchMetadata(metadataPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	current, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if desktopHash(current) != meta.PatchedSHA256 {
		return fmt.Errorf("%s: app.asar changed after magpie patched it; leaving it and %s untouched", path, backup)
	}
	original, err := os.ReadFile(backup)
	if err != nil {
		return err
	}
	if desktopHash(original) != meta.OriginalSHA256 {
		return fmt.Errorf("%s: backup checksum does not match magpie's metadata", backup)
	}
	if err := desktopWriteAndSign(app, path, original, current); err != nil {
		return err
	}
	if err := os.Remove(metadataPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(backup); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func desktopWriteAndSign(app, path string, data, rollback []byte) error {
	if err := edit.WriteAtomic(path, data); err != nil {
		return err
	}
	if err := desktopCodesign(app); err != nil {
		_ = edit.WriteAtomic(path, rollback)
		_ = desktopCodesign(app)
		return err
	}
	return nil
}

func desktopReadPatchMetadata(path string) (desktopPatchMetadata, error) {
	var meta desktopPatchMetadata
	b, err := os.ReadFile(path)
	if err != nil {
		return meta, err
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		return meta, err
	}
	if meta.Version != desktopPatchVersion || meta.PatchedSHA256 == "" || meta.OriginalSHA256 == "" {
		return meta, fmt.Errorf("%s: unsupported or incomplete magpie patch metadata", path)
	}
	return meta, nil
}

func desktopParseAsar(b []byte) (*desktopAsar, error) {
	headerLen, dataStart, err := desktopAsarLayout(b)
	if err != nil {
		return nil, err
	}
	var root desktopAsarNode
	dec := json.NewDecoder(bytes.NewReader(b[16 : 16+headerLen]))
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("ASAR header: %w", err)
	}
	if root.Files == nil {
		return nil, errors.New("ASAR header has no files")
	}
	return &desktopAsar{root: &root, headerLen: headerLen, dataStart: dataStart}, nil
}

func desktopAsarLayout(b []byte) (int, int, error) {
	if len(b) < 16 || binary.LittleEndian.Uint32(b[0:4]) != 4 {
		return 0, 0, errors.New("not an ASAR v4 file")
	}
	headerLen := int(binary.LittleEndian.Uint32(b[12:16]))
	if headerLen <= 0 || 16+headerLen > len(b) {
		return 0, 0, errors.New("invalid ASAR JSON header length")
	}
	return headerLen, 16 + headerLen, nil
}

func (a *desktopAsar) chunk(b []byte, node *desktopAsarNode) ([]byte, error) {
	if node == nil || node.Integrity == nil {
		return nil, errors.New("ASAR index chunk has no integrity metadata")
	}
	off, err := strconv.ParseInt(node.Offset, 10, 64)
	if err != nil || off < 0 || node.Size < 0 || off > int64(len(b)) || int64(node.Size) > int64(len(b))-off-int64(a.dataStart) {
		return nil, fmt.Errorf("invalid ASAR entry offset %q", node.Offset)
	}
	start := int64(a.dataStart) + off
	return b[start : start+int64(node.Size)], nil
}

func desktopWalkAsar(node *desktopAsarNode, prefix string, visit func(string, *desktopAsarNode)) {
	for name, child := range node.Files {
		path := name
		if prefix != "" {
			path = prefix + "/" + name
		}
		if child.Files != nil {
			desktopWalkAsar(child, path, visit)
		} else {
			visit(path, child)
		}
	}
}

func desktopIndexChunk(name string) bool {
	base := filepath.Base(name)
	return strings.HasPrefix(name, ".vite/build/") && strings.HasPrefix(base, "index.chunk-") && strings.HasSuffix(base, ".js")
}

func desktopSetIntegrity(node *desktopAsarNode, chunk []byte) error {
	if node.Integrity == nil || node.Integrity.BlockSize <= 0 || !strings.EqualFold(node.Integrity.Algorithm, "SHA256") {
		return errors.New("unsupported ASAR index chunk integrity")
	}
	node.Integrity.Hash = desktopHash(chunk)
	node.Integrity.Blocks = nil
	for n := 0; n < len(chunk); n += node.Integrity.BlockSize {
		end := min(n+node.Integrity.BlockSize, len(chunk))
		node.Integrity.Blocks = append(node.Integrity.Blocks, desktopHash(chunk[n:end]))
	}
	return nil
}

func desktopHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func desktopHasAnySignature(chunk []byte) bool {
	for _, p := range desktopOfficialToolPatch {
		if bytes.Contains(chunk, []byte(p.old)) || bytes.Contains(chunk, []byte(p.new)) {
			return true
		}
	}
	return false
}

func desktopArchiveIsPatched(b []byte) bool {
	return desktopArchiveGateState(b, false)
}

func desktopArchiveHasOriginalGates(b []byte) bool {
	return desktopArchiveGateState(b, true)
}

func desktopArchiveGateState(b []byte, original bool) bool {
	archive, err := desktopParseAsar(b)
	if err != nil {
		return false
	}
	found := false
	desktopWalkAsar(archive.root, "", func(name string, node *desktopAsarNode) {
		if found || !desktopIndexChunk(name) {
			return
		}
		chunk, err := archive.chunk(b, node)
		if err != nil {
			return
		}
		found = !slices.ContainsFunc(desktopOfficialToolPatch, func(p struct {
			name string
			old  string
			new  string
		}) bool {
			from, to := p.old, p.new
			if !original {
				from, to = p.new, p.old
			}
			return bytes.Count(chunk, []byte(from)) != 1 || bytes.Count(chunk, []byte(to)) != 0
		})
	})
	return found
}

func desktopPatchChunk(chunk []byte) error {
	return desktopReplaceSignatures(chunk, false)
}

func desktopRestoreChunk(chunk []byte) error {
	return desktopReplaceSignatures(chunk, true)
}

func desktopReplaceSignatures(chunk []byte, restore bool) error {
	for _, p := range desktopOfficialToolPatch {
		from, to := p.old, p.new
		if restore {
			from, to = to, from
		}
		if len(from) != len(to) {
			return fmt.Errorf("%s signature is not equal length", p.name)
		}
		fromN := bytes.Count(chunk, []byte(from))
		toN := bytes.Count(chunk, []byte(to))
		switch {
		case fromN == 1 && toN == 0:
			i := bytes.Index(chunk, []byte(from))
			copy(chunk[i:i+len(to)], to)
		default:
			return fmt.Errorf("%s signature appears %d/%d times", p.name, fromN, toN)
		}
	}
	return nil
}

func desktopSyncOfficialTools() error {
	if desktopdir.OS != "darwin" {
		return nil
	}
	app := desktopClaudeApp()
	if app == "" {
		return nil
	}
	return desktopPatchOfficialTools(app)
}

func desktopRestoreOfficialToolsIfUnused() error {
	if desktopdir.OS != "darwin" {
		return nil
	}
	home, _ := os.UserHomeDir()
	if desktopWiredAny(desktopSets(desktopdir.OS, home, os.Getenv)) {
		return nil
	}
	app := desktopClaudeApp()
	if app == "" {
		return nil
	}
	return desktopRestoreOfficialTools(app)
}
