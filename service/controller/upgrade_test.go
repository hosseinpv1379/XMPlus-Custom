package controller

import (
	"encoding/json"
	"github.com/XMPlusDev/XMPlus/internal/release"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestReleasePolicy(t *testing.T) {
	var r releaseInfo
	hash := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	check(t, json.Unmarshal([]byte(`{"assets":[{"name":"XMPlus-linux-amd64","digest":"sha256:`+hash+`"}]}`), &r))
	for _, tag := range []string{"v1.4.0-custom.5", "../other", "v1.4.0-custom.7/abc", ""} {
		r.Tag = tag
		if _, e := r.checksum(); e == nil {
			t.Fatal(tag)
		}
	}
	r.Tag = release.Tag
	digest, e := r.checksum()
	check(t, e)
	dir := t.TempDir()
	check(t, stageBinary(dir+"/ok", strings.NewReader("abc"), digest))
	if stageBinary(dir+"/bad", strings.NewReader("tampered"), digest) == nil {
		t.Fatal("digest mismatch accepted")
	}
	r.Prerelease = true
	if _, e = r.checksum(); e == nil {
		t.Fatal("prerelease accepted")
	}
}

func TestActivation(t *testing.T) {
	for _, fail := range []bool{false, true} {
		dir := t.TempDir()
		check(t, os.Mkdir(dir+"/stage", 0700))
		for name, data := range map[string]string{"bin": "old", "stage/next": "new", "flock": "#!/bin/sh\nexit 0", "systemctl": `#!/bin/sh
if [ "$FAIL" = true ] && [ "$(cat "$BIN")" = new ]; then exit 1; fi
exit 0`} {
			check(t, os.WriteFile(dir+"/"+name, []byte(data), 0700))
		}
		t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
		t.Setenv("BIN", dir+"/bin")
		expected := "new"
		t.Setenv("FAIL", "false")
		if fail {
			expected = "old"
			t.Setenv("FAIL", "true")
		}
		check(t, exec.Command("/bin/sh", "-c", activate, "upgrade", dir, dir+"/bin", dir+"/stage", "example.service").Run())
		b, e := os.ReadFile(dir + "/bin")
		check(t, e)
		if string(b) != expected {
			t.Fatal("unexpected active version")
		}
	}
}
