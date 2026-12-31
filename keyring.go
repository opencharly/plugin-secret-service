package secretservice

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/godbus/dbus/v5"

	"github.com/opencharly/spec/callerror"
	"github.com/opencharly/spec/climodel"
	"github.com/opencharly/spec/spec"
)

// The names of the Secret Service API (https://specifications.freedesktop.org/secret-service-spec/latest/).
const (
	serviceName       = "org.freedesktop.secrets"
	servicePath       = dbus.ObjectPath("/org/freedesktop/secrets")
	defaultCollection = dbus.ObjectPath("/org/freedesktop/secrets/aliases/default")
	noObject          = dbus.ObjectPath("/")

	service    = "org.freedesktop.Secret.Service."
	collection = "org.freedesktop.Secret.Collection."
	item       = "org.freedesktop.Secret.Item."
	prompt     = "org.freedesktop.Secret.Prompt"
)

// keyring is the Secret Service on the message bus at this address. A secret is the one item, of any
// collection, with the attributes `application: charly` and `name: <its name>`.
type keyring struct{ bus string }

func attributes(name spec.Name) map[string]string {
	return map[string]string{"application": "charly", "name": string(name)}
}

// secret is the API's structure of a value on its way over the bus.
type secret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

func (k keyring) read(ctx context.Context, in spec.SecretKey) (value spec.SecretValue, err error) {
	err = k.open(ctx, func(s session) error {
		path, err := s.held(in.Name)
		if err != nil {
			return err
		}
		var found secret
		err = s.call(path, item+"GetSecret", []any{s.path}, &found)
		value.Value = spec.Base64(base64.StdEncoding.EncodeToString(found.Value))
		return err
	})
	return value, err
}

// write gives the secret's item the value, and creates it in the default collection when there is none.
func (k keyring) write(ctx context.Context, in spec.SecretWrite) error {
	value, err := base64.StdEncoding.DecodeString(string(in.Value))
	if err != nil {
		return callerror.Errorf("invalid", "the value of secret %q is no Base64", in.Name)
	}
	return k.open(ctx, func(s session) error {
		path, err := s.find(in.Name)
		if err != nil {
			return err
		}
		// Keyring programs show a text as the item's password, and anything else as an attachment.
		kind := "application/octet-stream"
		if utf8.Valid(value) {
			kind = "text/plain"
		}
		held := secret{Session: s.path, Parameters: []byte{}, Value: value, ContentType: kind}
		if path != "" {
			return s.call(path, item+"SetSecret", []any{held})
		}
		if err := s.unlock(defaultCollection); err != nil {
			return err
		}
		properties := map[string]dbus.Variant{
			item + "Label":      dbus.MakeVariant("charly: " + string(in.Name)),
			item + "Attributes": dbus.MakeVariant(attributes(in.Name)),
		}
		var asked dbus.ObjectPath
		if err := s.call(defaultCollection, collection+"CreateItem", []any{properties, held, true}, &path, &asked); err != nil {
			return err
		}
		return s.answer(asked)
	})
}

// enumerate answers the name of every item of charly's, whether it is locked or not. One whose name no request
// could give is not charly's.
func (k keyring) enumerate(ctx context.Context, _ spec.EnumerateInput) (list spec.NameList, err error) {
	list.Name = []spec.Name{}
	err = k.open(ctx, func(s session) error {
		open, locked, err := s.search(map[string]string{"application": "charly"})
		if err != nil {
			return err
		}
		for _, path := range append(open, locked...) {
			var with map[string]string
			if err := s.call(path, "org.freedesktop.DBus.Properties.Get", []any{strings.TrimSuffix(item, "."), "Attributes"}, &with); err != nil {
				return err
			}
			if climodel.ValidateGenerated("#Name", with["name"]) == nil {
				list.Name = append(list.Name, spec.Name(with["name"]))
			}
		}
		slices.Sort(list.Name)
		list.Name = slices.Compact(list.Name)
		return nil
	})
	return list, err
}

// erase deletes the secret's item.
func (k keyring) erase(ctx context.Context, in spec.SecretKey) error {
	return k.open(ctx, func(s session) error {
		path, err := s.held(in.Name)
		if err != nil {
			return err
		}
		var asked dbus.ObjectPath
		if err := s.call(path, item+"Delete", nil, &asked); err != nil {
			return err
		}
		return s.answer(asked)
	})
}

// session is one conversation with the service, whose values travel over the user's own bus as they are.
type session struct {
	ctx  context.Context
	conn *dbus.Conn
	path dbus.ObjectPath
}

// open has use talk to the service on a connection of its own, which ends the session when it closes. What fails
// there without a code of its own is `unavailable`: the keyring is locked or does not answer (D-KEYRING-4).
func (k keyring) open(ctx context.Context, use func(session) error) (err error) {
	defer func() {
		_, coded := errors.AsType[*callerror.Error](err)
		switch {
		case err == nil || coded:
		case ctx.Err() != nil:
			err = ctx.Err()
		default:
			err = callerror.Errorf("unavailable", "%s", err)
		}
	}()
	conn, err := dbus.Connect(k.bus, dbus.WithContext(ctx))
	if err != nil {
		return fmt.Errorf("the session bus %s: %w", k.bus, err)
	}
	defer func() { err = errors.Join(err, conn.Close()) }()
	s := session{ctx: ctx, conn: conn}
	var algorithm dbus.Variant
	if err := s.call(servicePath, service+"OpenSession", []any{"plain", dbus.MakeVariant("")}, &algorithm, &s.path); err != nil {
		return err
	}
	return use(s)
}

// call calls one method of the service and stores what it returns.
func (s session) call(path dbus.ObjectPath, method string, in []any, out ...any) error {
	err := s.conn.Object(serviceName, path).CallWithContext(s.ctx, method, 0, in...).Store(out...)
	if err != nil {
		return fmt.Errorf("the keyring: %s: %w", method, err)
	}
	return nil
}

// held is the secret's item, unlocked.
func (s session) held(name spec.Name) (dbus.ObjectPath, error) {
	path, err := s.find(name)
	if err == nil && path == "" {
		err = callerror.Errorf("not_found", "the keyring holds no secret %q", name)
	}
	return path, err
}

// find is held, but empty for a secret the keyring does not hold.
func (s session) find(name spec.Name) (dbus.ObjectPath, error) {
	open, locked, err := s.search(attributes(name))
	if err != nil {
		return "", err
	}
	switch found := append(open, locked...); len(found) {
	case 0:
		return "", nil
	case 1:
		return found[0], s.unlock(found[0])
	default:
		return "", callerror.Errorf("conflict", "the keyring holds %d items for secret %q", len(found), name)
	}
}

// search is every item with these attributes, among others it may have.
func (s session) search(with map[string]string) (open, locked []dbus.ObjectPath, err error) {
	err = s.call(servicePath, service+"SearchItems", []any{with}, &open, &locked)
	return open, locked, err
}

// unlock unlocks an item or a collection. The service asks the user for the password where it has to.
func (s session) unlock(path dbus.ObjectPath) error {
	var unlocked []dbus.ObjectPath
	var asked dbus.ObjectPath
	if err := s.call(servicePath, service+"Unlock", []any{[]dbus.ObjectPath{path}}, &unlocked, &asked); err != nil {
		return err
	}
	return s.answer(asked)
}

// answer has the service show the prompt it asked for, if any, and waits until the user answered it.
func (s session) answer(asked dbus.ObjectPath) error {
	if asked == noObject {
		return nil
	}
	match := []dbus.MatchOption{dbus.WithMatchObjectPath(asked), dbus.WithMatchInterface(prompt), dbus.WithMatchMember("Completed")}
	if err := s.conn.AddMatchSignalContext(s.ctx, match...); err != nil {
		return fmt.Errorf("the keyring's prompt: %w", err)
	}
	completed := make(chan *dbus.Signal, 1)
	s.conn.Signal(completed)
	if err := s.call(asked, prompt+".Prompt", []any{""}); err != nil {
		return err
	}
	select {
	case <-s.ctx.Done():
		return s.ctx.Err()
	case signal, ok := <-completed:
		if !ok {
			return errors.New("the keyring's prompt: the session bus closed the connection")
		}
		var dismissed bool
		var result dbus.Variant
		if err := dbus.Store(signal.Body, &dismissed, &result); err != nil {
			return fmt.Errorf("the keyring's prompt: %w", err)
		}
		if dismissed {
			return errors.New("the keyring is locked, and its prompt was not answered")
		}
		return nil
	}
}
