//go:build unix

package auth

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"text/template"
)

func TestRenderAwsTemplateModes(t *testing.T) {
	for _, mask := range []int{0o022, 0o002, 0o000} {
		old := syscall.Umask(mask)
		home := t.TempDir()
		t.Setenv("HOME", home)
		tmpl := template.Must(template.New("x").Parse("data"))
		err := renderAwsTemplate("credentials", tmpl, nil)
		syscall.Umask(old)
		if err != nil {
			t.Fatal(err)
		}
		dir, err := os.Stat(filepath.Join(home, ".aws"))
		if err != nil {
			t.Fatal(err)
		}
		file, err := os.Stat(filepath.Join(home, ".aws", "credentials"))
		if err != nil {
			t.Fatal(err)
		}
		if dir.Mode().Perm()&0o007 != 0 || file.Mode().Perm()&0o007 != 0 {
			t.Fatalf("umask %o: other-access bits set: dir %o file %o", mask, dir.Mode().Perm(), file.Mode().Perm())
		}
		if dir.Mode().Perm()&0o700 != 0o700 || file.Mode().Perm()&0o600 != 0o600 {
			t.Fatalf("umask %o: owner lost access: dir %o file %o", mask, dir.Mode().Perm(), file.Mode().Perm())
		}
	}
}
