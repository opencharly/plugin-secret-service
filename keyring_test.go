package secretservice

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/opencharly/spec/callerror"
	"github.com/opencharly/spec/spec"
)

// busConfig is a session bus that starts no service itself, so nothing but the test's keyring answers on it.
const busConfig = `<busconfig><type>session</type><listen>unix:path=SOCKET</listen><policy context="default">
<allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy></busconfig>`

// live starts GNOME Keyring on a bus and with files of the test's own, never the user's keyring.
func live(t *testing.T) keyring {
	t.Helper()
	for _, program := range []string{"dbus-daemon", "gnome-keyring-daemon"} {
		if _, err := exec.LookPath(program); err != nil {
			t.Skipf("this host has no %s, so nothing here proves the driver against a keyring", program)
		}
	}
	// A socket's path has at most 107 bytes, which t.TempDir can exceed.
	home, err := os.MkdirTemp("", "kr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	config, socket := filepath.Join(home, "bus.conf"), filepath.Join(home, "bus")
	if err := os.WriteFile(config, []byte(strings.ReplaceAll(busConfig, "SOCKET", socket)), 0o600); err != nil {
		t.Fatal(err)
	}
	k := keyring{bus: "unix:path=" + socket}
	// The bus prints its address once it listens.
	says := start(t, home, "", "dbus-daemon", "--nofork", "--print-address", "--config-file="+config)
	if _, err := bufio.NewReader(says).ReadString('\n'); err != nil {
		t.Fatalf("the bus did not start: %v", err)
	}

	conn, err := dbus.Connect(k.bus)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.AddMatchSignal(dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, serviceName)); err != nil {
		t.Fatal(err)
	}
	owned := make(chan *dbus.Signal, 1)
	conn.Signal(owned)
	start(t, home, "a password", "gnome-keyring-daemon", "--foreground", "--unlock", "--components=secrets")
	select {
	case <-owned:
	case <-time.After(20 * time.Second):
		t.Fatal("the keyring did not appear on the bus")
	}
	return k
}

// start runs a program of the test's session until the test ends, and answers its output.
func start(t *testing.T, home, stdin, program string, args ...string) io.Reader {
	t.Helper()
	cmd := exec.Command(program, args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "XDG_RUNTIME_DIR=" + home, "XDG_DATA_HOME=" + home,
		"DBUS_SESSION_BUS_ADDRESS=unix:path=" + filepath.Join(home, "bus")}
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return out
}

// in runs one conversation with the test's keyring beside the driver's own.
func in(t *testing.T, k keyring, use func(session) error) {
	t.Helper()
	if err := k.open(t.Context(), use); err != nil {
		t.Fatal(err)
	}
}

// store writes the secret, and value is what read answers: the value, or the error.
func store(t *testing.T, k keyring, name string, value []byte) error {
	t.Helper()
	return k.write(t.Context(), spec.SecretWrite{Name: spec.Name(name), Value: spec.Base64(base64.StdEncoding.EncodeToString(value))})
}

func value(t *testing.T, k keyring, name string) ([]byte, error) {
	t.Helper()
	held, err := k.read(t.Context(), spec.SecretKey{Name: spec.Name(name)})
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(string(held.Value))
}

func names(t *testing.T, k keyring, want ...spec.Name) {
	t.Helper()
	got, err := k.enumerate(t.Context(), spec.EnumerateInput{})
	if err != nil || got.Name == nil || !slices.Equal(got.Name, want) {
		t.Errorf("names %v, %v, want %v", got.Name, err, want)
	}
}

// fails says whether err has the code and names what it is about.
func fails(t *testing.T, what string, err error, code codes.Code, about string) {
	t.Helper()
	if status.Code(callerror.Answer(err)) != code || !strings.Contains(err.Error(), about) {
		t.Errorf("%s: %v, want %s about %q", what, err, code, about)
	}
}

func TestTheKeyringKeepsASecret(t *testing.T) {
	k := live(t)
	_, err := value(t, k, "openai-key")
	fails(t, "a secret nobody stored", err, codes.NotFound, "openai-key")
	for _, want := range [][]byte{[]byte("first"), []byte("second\n"), {0, 0xff, 1}, {}} {
		if err := store(t, k, "openai-key", want); err != nil {
			t.Fatalf("write %q: %v", want, err)
		}
		if got, err := value(t, k, "openai-key"); err != nil || !bytes.Equal(got, want) {
			t.Errorf("read %q, %v, want %q", got, err, want)
		}
	}
	_, err = value(t, k, "openai")
	fails(t, "another secret", err, codes.NotFound, "openai")
	in(t, k, func(s session) error {
		path, err := s.find("openai-key") // it fails if a write added a second item
		if err != nil {
			return err
		}
		label, err := s.conn.Object(serviceName, path).GetProperty(item + "Label")
		if label.Value() != "charly: openai-key" {
			t.Errorf("the item is labelled %v", label)
		}
		return err
	})
}

// add creates an item of another program, or one more of charly's, with these attributes.
func add(t *testing.T, k keyring, with map[string]string) {
	t.Helper()
	in(t, k, func(s session) error {
		var path, asked dbus.ObjectPath
		return s.call(defaultCollection, collection+"CreateItem", []any{map[string]dbus.Variant{
			item + "Label": dbus.MakeVariant("theirs"), item + "Attributes": dbus.MakeVariant(with),
		}, secret{s.path, []byte{}, []byte("theirs"), "text/plain"}, false}, &path, &asked)
	})
}

// D-KEYRING-3: the driver names and erases what it keeps for charly, and never an item of another program.
func TestTheKeyringNamesAndErasesCharlysOnly(t *testing.T) {
	k := live(t)
	names(t, k)
	other := map[string]string{"application": "mail", "name": "openai-key"}
	add(t, k, other)
	_, err := value(t, k, "openai-key")
	fails(t, "read the item of another program", err, codes.NotFound, "openai-key")
	fails(t, "erase the item of another program", k.erase(t.Context(), spec.SecretKey{Name: "openai-key"}), codes.NotFound, "openai-key")
	for _, name := range []string{"openai-key", "github-token"} {
		if err := store(t, k, name, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	add(t, k, map[string]string{"application": "charly", "name": "No Name Of A Secret"})
	names(t, k, "github-token", "openai-key")
	if err := k.erase(t.Context(), spec.SecretKey{Name: "openai-key"}); err != nil {
		t.Fatal(err)
	}
	names(t, k, "github-token")
	fails(t, "a second erase", k.erase(t.Context(), spec.SecretKey{Name: "openai-key"}), codes.NotFound, "openai-key")
	in(t, k, func(s session) error {
		open, locked, err := s.search(other)
		if len(open)+len(locked) != 1 {
			t.Errorf("the item of another program: %d open, %d locked, want one", len(open), len(locked))
		}
		return err
	})
}

func TestTwoItemsForOneSecretAreAConflict(t *testing.T) {
	k := live(t)
	for _, extra := range []string{"a", "b"} {
		with := attributes("token")
		with["by"] = extra
		add(t, k, with)
	}
	const about = `the keyring holds 2 items for secret "token"`
	_, err := value(t, k, "token")
	fails(t, "read", err, codes.Aborted, about)
	fails(t, "write", store(t, k, "token", nil), codes.Aborted, about)
	fails(t, "erase", k.erase(t.Context(), spec.SecretKey{Name: "token"}), codes.Aborted, about)
	names(t, k, "token")
}

// D-KEYRING-4: a locked backend is `unavailable`. The names are no secret of the keyring, so it gives them all.
func TestALockedKeyringSaysSo(t *testing.T) {
	k := live(t)
	if err := store(t, k, "token", []byte("hunter2")); err != nil {
		t.Fatal(err)
	}
	in(t, k, func(s session) error {
		var locked []dbus.ObjectPath
		var asked dbus.ObjectPath
		return s.call(servicePath, service+"Lock", []any{[]dbus.ObjectPath{defaultCollection}}, &locked, &asked)
	})
	// The test's session has no program that could show the prompt.
	_, err := value(t, k, "token")
	fails(t, "read", err, codes.Unavailable, "")
	fails(t, "write", store(t, k, "other", []byte("x")), codes.Unavailable, "")
	fails(t, "erase", k.erase(t.Context(), spec.SecretKey{Name: "token"}), codes.Unavailable, "")
	names(t, k, "token")
}

func TestACallEndsWithItsContext(t *testing.T) {
	k := live(t)
	ended, end := context.WithCancel(t.Context())
	end()
	_, err := k.read(ended, spec.SecretKey{Name: "token"})
	fails(t, "a call whose context has ended", err, codes.Canceled, "")
}

func TestWithoutABusTheDriverNamesIt(t *testing.T) {
	k := keyring{bus: "unix:path=" + filepath.Join(t.TempDir(), "bus")}
	_, err := value(t, k, "token")
	fails(t, "read", err, codes.Unavailable, "the session bus "+k.bus)
	_, err = k.enumerate(t.Context(), spec.EnumerateInput{})
	fails(t, "enumerate", err, codes.Unavailable, "the session bus "+k.bus)
}
