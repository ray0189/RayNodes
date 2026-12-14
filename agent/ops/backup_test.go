package ops

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const pw = "repository-password-1"

func TestRepoValidate(t *testing.T) {
	ok := []string{"/srv/backups/web", "sftp:backup@nas.lan:/srv/restic", "sftp://backup@nas.lan:2222//srv/restic", "rest:https://rs.example/web/",
		"rest:http://10.0.0.5:8000/web/", "s3:s3.amazonaws.com/bucket/web", "b2:bucket:web", "rclone:gdrive:backups/web"}
	bad := []string{"", "relative/path", "/srv/../etc", "sftp:-oProxyCommand=touch@x:/p", "sftp://-oProxyCommand=x/p", "sftp://u:pw@host//p",
		"rest:http://203.0.113.9/web/", "ftp://x", "rclone:--config=/x:p", "/srv/r\nx", "file:///etc"}
	for _, r := range ok {
		c := RepoConfig{Repository: r, Password: pw}
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", r, err)
		}
	}
	for _, r := range bad {
		c := RepoConfig{Repository: r, Password: pw}
		if err := c.Validate(); err == nil {
			t.Errorf("accepted %q", r)
		}
	}
	for _, c := range []RepoConfig{
		{Repository: "/srv/r", Password: "short"},
		{Repository: "/srv/r", Password: pw, Env: map[string]string{"LD_PRELOAD": "/tmp/x.so"}},
		{Repository: "/srv/r", Password: pw, Env: map[string]string{"AWS_ACCESS_KEY_ID": "a\nb"}},
	} {
		if err := c.Validate(); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	env := strings.Join((&RepoConfig{Repository: "/r", Password: pw, Env: map[string]string{"B2_ACCOUNT_ID": "id"}}).env(), "\n")
	if !strings.Contains(env, "RESTIC_PASSWORD="+pw) || !strings.Contains(env, "B2_ACCOUNT_ID=id") || strings.Contains(env, "RAYNODES") {
		t.Fatalf("env: %s", env)
	}
}

func TestRestoreTarget(t *testing.T) {
	restoreOwnerUID = os.Getuid()
	defer func() { restoreOwnerUID = 0 }()
	root, _ := filepath.EvalSymlinks(t.TempDir())
	os.Chmod(root, 0o755)
	os.MkdirAll(filepath.Join(root, "full"), 0o755)
	os.WriteFile(filepath.Join(root, "full", "f"), []byte("x"), 0o600)
	os.Symlink("/etc", filepath.Join(root, "link"))
	os.MkdirAll(filepath.Join(root, "open"), 0o777)
	os.Chmod(filepath.Join(root, "open"), 0o777)
	roots := []string{root}
	for target, want := range map[string]string{
		filepath.Join(root, "new"):       "",
		filepath.Join(root, "full"):      "not empty",
		filepath.Join(root, "link", "x"): "symbolic link",
		filepath.Join(root, "link"):      "not a directory",
		filepath.Join(root, "open", "x"): "not writable by others",
		root:                             "restore_roots",
		"/etc/x":                         "restore_roots",
		root + "/a/../../x":              "clean absolute",
	} {
		err := restoreTarget(roots, target)
		if (want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v (want %q)", target, err, want)
		}
	}
	if err := restoreTarget(nil, filepath.Join(root, "new")); err == nil {
		t.Fatal("restore allowed with no restore_roots")
	}
}

func TestBackupArgsValidate(t *testing.T) {
	base := BackupArgs{Repo: RepoConfig{Repository: "/srv/r", Password: pw}, Paths: []string{"/etc"}}
	for _, mut := range []func(*BackupArgs){
		func(a *BackupArgs) { a.Paths = []string{"etc"} },
		func(a *BackupArgs) { a.Paths = []string{"/etc/../root"} },
		func(a *BackupArgs) { a.Excludes = []string{"--files-from=/etc/shadow"} },
		func(a *BackupArgs) { a.Compression = "zstd" },
		func(a *BackupArgs) { a.Tag = "a b" },
		func(a *BackupArgs) { a.LimitUpKiB = -1 },
	} {
		a := base
		mut(&a)
		if a.validate() == nil {
			t.Errorf("accepted %+v", a)
		}
	}
	if err := base.validate(); err != nil {
		t.Fatal(err)
	}
}

// A stand-in restic: "cat config" fails as for a missing repository once,
// then the backup prints restic's JSON status and summary lines.
func TestDoBackupParsesResticJSON(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "restic")
	os.WriteFile(script, []byte(`#!/bin/sh
echo "$@" >> `+dir+`/calls
case "$1" in
cat) if [ -f `+dir+`/inited ]; then exit 0; fi; echo "Fatal: unable to open config file: stat /r/config: no such file or directory" >&2; echo "Is there a repository at the following location?" >&2; exit 1;;
init) touch `+dir+`/inited; echo created;;
unlock) exit 0;;
backup)
  [ "$RESTIC_PASSWORD" = "`+pw+`" ] || exit 9
  echo '{"message_type":"status","percent_done":0.5,"total_files":10,"files_done":5,"total_bytes":2048,"bytes_done":1024}'
  echo '{"message_type":"error","error":{"message":"permission denied"},"item":"/x"}'
  echo '{"message_type":"summary","files_new":7,"files_changed":1,"files_unmodified":2,"data_added":4096,"total_files_processed":10,"total_bytes_processed":2048,"total_duration":1.5,"snapshot_id":"0123456789abcdef0123456789abcdef"}'
  exit 3;;
esac
`), 0o755)
	resticCommand = script
	defer func() { resticCommand = "restic" }()
	var got []float64
	a := &BackupArgs{Repo: RepoConfig{Repository: "/r", Password: pw}, Paths: []string{"/etc"}, Excludes: []string{"*.tmp"}, LimitUpKiB: 512}
	res, err := doBackup(context.Background(), a, func(p float64, d string) { got = append(got, p) })
	if err != nil {
		t.Fatal(err)
	}
	if !res.Created || res.SnapshotID[:8] != "01234567" || res.FilesNew != 7 || res.Warnings != 1 || res.DataAdded != 4096 {
		t.Fatalf("%+v", res)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if !strings.Contains(string(calls), "--exclude *.tmp --limit-upload 512 -- /etc") || strings.Contains(string(calls), pw) {
		t.Fatalf("calls: %s", calls)
	}
	if len(got) < 3 || got[len(got)-1] != 1 {
		t.Fatalf("progress %v", got)
	}
}
