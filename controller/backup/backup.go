// Package backup writes and restores an encrypted copy of a controller's
// state: a consistent database snapshot, the CA certificate and key, the
// secret-sealing key and the Cloudflare tunnel token if present. Restoring it
// on a new machine keeps every node enrolled: agents pin the CA fingerprint
// and present certificates that the restored database still trusts.
//
// The archive is a tar stream encrypted with age (scrypt passphrase
// recipient; ChaCha20-Poly1305), so a backup is useless without the
// passphrase and any modification is detected.
package backup

import (
	"archive/tar"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"time"

	"filippo.io/age"
	_ "modernc.org/sqlite"
)

const (
	Format      = "raynodes-controller-backup/1"
	MinPassLen  = 12
	maxEntry    = 4 << 30
	manifestTar = "MANIFEST.json"
)

// Files copied as they are (relative to the data directory), if present.
var plainFiles = []string{"ca.crt", "ca.key", "secret.key", "cloudflared/token"}

type Manifest struct {
	Format    string            `json:"format"`
	Created   time.Time         `json:"created"`
	Version   string            `json:"controller_version"`
	Files     map[string]string `json:"files"` // name → sha256
	SchemaVer int               `json:"schema_version"`
}

func checkPass(p string) error {
	if len(p) < MinPassLen {
		return fmt.Errorf("the passphrase must be at least %d characters", MinPassLen)
	}
	return nil
}

// Create writes an encrypted backup of dataDir to w.
func Create(dataDir string, w io.Writer, passphrase, version string) (*Manifest, error) {
	if err := checkPass(passphrase); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(dataDir, ".backup-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	os.Chmod(tmp, 0o700)
	snap := filepath.Join(tmp, "raynodes.db")
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dataDir, "raynodes.db")+"?_pragma=busy_timeout(10000)")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	// VACUUM INTO takes a transactionally consistent copy while the
	// controller keeps running.
	if _, err := db.Exec(`VACUUM INTO ?`, snap); err != nil {
		return nil, fmt.Errorf("database snapshot: %w", err)
	}
	m := &Manifest{Format: Format, Created: time.Now().UTC(), Version: version, Files: map[string]string{}}
	db.QueryRow(`PRAGMA user_version`).Scan(&m.SchemaVer)

	rcp, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return nil, err
	}
	enc, err := age.Encrypt(w, rcp)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(enc)
	add := func(name, path string) error {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", name)
		}
		h := sha256.New()
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: fi.Size(), ModTime: fi.ModTime(), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		if _, err := io.Copy(io.MultiWriter(tw, h), f); err != nil {
			return err
		}
		m.Files[name] = hex.EncodeToString(h.Sum(nil))
		return nil
	}
	if err := add("raynodes.db", snap); err != nil {
		return nil, err
	}
	for _, name := range plainFiles {
		p := filepath.Join(dataDir, name)
		if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
			if name == "ca.crt" || name == "ca.key" {
				return nil, fmt.Errorf("%s is missing from %s", name, dataDir)
			}
			continue
		}
		if err := add(name, p); err != nil {
			return nil, err
		}
	}
	mb, _ := json.MarshalIndent(m, "", "  ")
	if err := tw.WriteHeader(&tar.Header{Name: manifestTar, Mode: 0o600, Size: int64(len(mb)), ModTime: m.Created, Typeflag: tar.TypeReg}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(mb); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return m, enc.Close()
}

func allowed(name string) bool {
	if name == "raynodes.db" || name == manifestTar {
		return true
	}
	for _, f := range plainFiles {
		if name == f {
			return true
		}
	}
	return false
}

// Restore decrypts a backup into dataDir, which must be empty (or absent)
// unless force is set. Nothing is written to dataDir until the whole archive
// has decrypted, every checksum matched and the database passed an
// integrity check; then files are moved into place.
func Restore(r io.Reader, dataDir, passphrase string, force bool) (*Manifest, error) {
	id, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return nil, err
	}
	dec, err := age.Decrypt(r, id)
	if err != nil {
		return nil, errors.New("cannot decrypt: wrong passphrase or not a RayNodes backup")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	if ents, _ := os.ReadDir(dataDir); len(ents) > 0 && !force {
		return nil, fmt.Errorf("%s is not empty; restore into an empty directory (or pass --force to replace its contents)", dataDir)
	}
	stage, err := os.MkdirTemp(dataDir, ".restore-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	got := map[string]string{}
	var man *Manifest
	tr := tar.NewReader(dec)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("damaged backup: %w", err)
		}
		// Only known names: no paths, links or devices from the archive.
		if h.Typeflag != tar.TypeReg || !allowed(h.Name) || h.Size < 0 || h.Size > maxEntry {
			return nil, fmt.Errorf("unexpected entry %q in backup", h.Name)
		}
		if _, dup := got[h.Name]; dup {
			return nil, fmt.Errorf("duplicate entry %q in backup", h.Name)
		}
		if h.Name == manifestTar {
			b, err := io.ReadAll(io.LimitReader(tr, 1<<20))
			if err != nil {
				return nil, err
			}
			man = &Manifest{}
			if json.Unmarshal(b, man) != nil || man.Format != Format {
				return nil, errors.New("unsupported backup format")
			}
			got[h.Name] = ""
			continue
		}
		dst := filepath.Join(stage, filepath.FromSlash(h.Name))
		os.MkdirAll(filepath.Dir(dst), 0o700)
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		hs := sha256.New()
		_, err = io.Copy(io.MultiWriter(f, hs), io.LimitReader(tr, h.Size))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, err
		}
		got[h.Name] = hex.EncodeToString(hs.Sum(nil))
	}
	if man == nil {
		return nil, errors.New("backup has no manifest")
	}
	for name, sum := range man.Files {
		if got[name] != sum {
			return nil, fmt.Errorf("checksum mismatch for %s", name)
		}
	}
	for name := range got {
		if _, ok := man.Files[name]; !ok && name != manifestTar {
			return nil, fmt.Errorf("%s is not listed in the manifest", name)
		}
	}
	for _, need := range []string{"raynodes.db", "ca.crt", "ca.key"} {
		if got[need] == "" {
			return nil, fmt.Errorf("backup lacks %s", need)
		}
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(stage, "raynodes.db")+"?mode=ro")
	if err != nil {
		return nil, err
	}
	var ic string
	err = db.QueryRow(`PRAGMA integrity_check`).Scan(&ic)
	db.Close()
	if err != nil || ic != "ok" {
		return nil, errors.New("the database in the backup failed its integrity check")
	}
	// Move into place: remove the old database files first so no stale WAL
	// is replayed over the restored database.
	for _, sfx := range []string{"", "-wal", "-shm"} {
		os.Remove(filepath.Join(dataDir, "raynodes.db"+sfx))
	}
	for name := range man.Files {
		dst := filepath.Join(dataDir, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(dst), 0o700)
		if err := os.Rename(filepath.Join(stage, filepath.FromSlash(name)), dst); err != nil {
			return nil, err
		}
	}
	return man, nil
}
