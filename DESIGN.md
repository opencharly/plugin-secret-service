# DESIGN.md — plugin-secret-service: the driver `secret_service`

The umbrella `DESIGN.md` holds the laws and the rules general to every word. This file holds the design of
the secret driver `secret_service`, which this repository serves. Its rules have ids of their own,
`D-KEYRING-<n>`.

**D-KEYRING-1 The secret driver `secret_service` keeps the values of secrets in the keyring of the desktop
session: an item of the Secret Service, the interface that GNOME Keyring, KDE Wallet and KeePassXC offer to
other programs.** It is the driver of secrets on every machine whose own settings, the local document
`~/.config/charly/charly.yml`, name no other one.

**D-KEYRING-2 charly finds an item by its two attributes, `application` and `name`, in any of the user's
keyrings; one secret is one item.** With two items for one name, charly uses neither and says so: the user
deletes one of them in the program that manages the keyring.

**D-KEYRING-3 The driver marks its entries and never reads, names or changes others.** It lists only the
names of charly's own secrets, once and in order, and deletes one by its name, with `not_found` when there
is none; a program attached where secrets are kept can do the same.

**D-KEYRING-4 When the keyring is locked, the keyring asks the user for its password with its own prompt;
when the user dismisses it, or the keyring does not answer, charly says that the keyring is locked
(`unavailable`).** The keyring has to be on the session bus that systemd opens for the user,
`/run/user/<uid>/bus`; on a machine without a desktop, no keyring may be running there, and charly then
says that the driver is unavailable.

## Shapes

The plugin serves `driver:secret_service`; `keyring.go` holds the Secret Service API calls and attributes.
