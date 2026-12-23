package secretservice

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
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

func TestTheKeyringKeepsASecret(t *testing.T) {
	k := live(t)
	if value, held, err := k.Read(t.Context(), "openai-key"); err != nil || held {
		t.Fatalf("a secret nobody stored: %q, held %v, %v", value, held, err)
	}
	for _, value := range [][]byte{[]byte("first"), []byte("second\n"), {0, 0xff, 1}, {}} {
		if err := k.Write(t.Context(), "openai-key", value); err != nil {
			t.Fatalf("write %q: %v", value, err)
		}
		if got, held, err := k.Read(t.Context(), "openai-key"); err != nil || !held || !bytes.Equal(got, value) {
			t.Errorf("read %q, held %v, %v, want %q", got, held, err, value)
		}
	}
	if value, held, err := k.Read(t.Context(), "openai"); err != nil || held {
		t.Errorf("another secret: %q, held %v, %v", value, held, err)
	}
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

// D-PROTO-20: the driver names and erases what it keeps for charly, and never an item of another program.
func TestTheKeyringNamesAndErasesCharlysOnly(t *testing.T) {
	k := live(t)
	names := func(want ...string) {
		t.Helper()
		got, err := k.Names(t.Context())
		slices.Sort(got)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("names %v, %v, want %v", got, err, want)
		}
	}
	names()
	for _, name := range []string{"openai-key", "github-token"} {
		if err := k.Write(t.Context(), name, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	other := map[string]string{"application": "mail", "name": "openai-key"}
	in(t, k, func(s session) error {
		var path, asked dbus.ObjectPath
		return s.call(defaultCollection, collection+"CreateItem", []any{map[string]dbus.Variant{
			item + "Label": dbus.MakeVariant("mail"), item + "Attributes": dbus.MakeVariant(other),
		}, secret{s.path, []byte{}, []byte("theirs"), "text/plain"}, false}, &path, &asked)
	})
	names("github-token", "openai-key")
	if held, err := k.Erase(t.Context(), "openai-key"); err != nil || !held {
		t.Fatalf("erase: held %v, %v", held, err)
	}
	names("github-token")
	if held, err := k.Erase(t.Context(), "openai-key"); err != nil || held {
		t.Errorf("a second erase: held %v, %v", held, err)
	}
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
	in(t, k, func(s session) error {
		for _, extra := range []string{"a", "b"} {
			with := attributes("token")
			with["by"] = extra
			var path, asked dbus.ObjectPath
			err := s.call(defaultCollection, collection+"CreateItem", []any{map[string]dbus.Variant{
				item + "Label": dbus.MakeVariant(extra), item + "Attributes": dbus.MakeVariant(with),
			}, secret{s.path, []byte{}, []byte(extra), "text/plain"}, false}, &path, &asked)
			if err != nil {
				return err
			}
		}
		return nil
	})
	want := `conflict: the keyring holds 2 items for secret "token"`
	if value, _, err := k.Read(t.Context(), "token"); err == nil || err.Error() != want {
		t.Errorf("read %q, %v, want %s", value, err, want)
	}
	if err := k.Write(t.Context(), "token", nil); err == nil || err.Error() != want {
		t.Errorf("write: %v, want %s", err, want)
	}
	if held, err := k.Erase(t.Context(), "token"); err == nil || held {
		t.Errorf("erase: held %v, %v, want %s", held, err, want)
	}
	if names, err := k.Names(t.Context()); err != nil || !slices.Contains(names, "token") {
		t.Errorf("names %v, %v", names, err)
	}
}

func TestALockedKeyringSaysSo(t *testing.T) {
	k := live(t)
	if err := k.Write(t.Context(), "token", []byte("hunter2")); err != nil {
		t.Fatal(err)
	}
	in(t, k, func(s session) error {
		var locked []dbus.ObjectPath
		var asked dbus.ObjectPath
		return s.call(servicePath, service+"Lock", []any{[]dbus.ObjectPath{defaultCollection}}, &locked, &asked)
	})
	// The test's session has no program that could show the prompt.
	if value, held, err := k.Read(t.Context(), "token"); err == nil || held {
		t.Errorf("read %q from a locked keyring", value)
	} else {
		t.Log(err)
	}
	if err := k.Write(t.Context(), "other", []byte("x")); err == nil {
		t.Error("wrote to a locked keyring")
	}
	if _, err := k.Erase(t.Context(), "token"); err == nil {
		t.Error("erased from a locked keyring")
	}
	if names, err := k.Names(t.Context()); err != nil || !slices.Equal(names, []string{"token"}) {
		t.Errorf("names of a locked keyring: %v, %v", names, err)
	}
}

func TestACallEndsWithItsContext(t *testing.T) {
	k := live(t)
	ended, end := context.WithCancel(t.Context())
	end()
	if _, _, err := k.Read(ended, "token"); err == nil {
		t.Error("a call whose context has ended was answered")
	}
}

func TestWithoutABusTheDriverNamesIt(t *testing.T) {
	k := keyring{bus: "unix:path=" + filepath.Join(t.TempDir(), "bus")}
	if _, _, err := k.Read(t.Context(), "token"); err == nil || !strings.Contains(err.Error(), "the session bus "+k.bus) {
		t.Errorf("read: %v", err)
	}
}
