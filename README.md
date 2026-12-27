# plugin-secret-service

The secret driver `secret_service`: keeps the values of secrets in the keyring of the desktop session.

## What it provides

- `driver:secret_service` — where charly reads a secret's value and stores one: an item of the Secret Service, the
  interface that GNOME Keyring, KDE Wallet and KeePassXC offer to other programs.

## Use it

This is the driver of secrets on every machine whose own settings, the local document `~/.config/charly/charly.yml`,
name no other one.

Store a value with any program that writes to the keyring, such as `secret-tool`, which asks for the value. For the
secret `openai-key`:

```bash
secret-tool store --label='charly: openai-key' application charly name openai-key
```

- charly finds the item by its two attributes, `application` and `name`, in any of your keyrings.
- One secret is one item. With two items for one name, charly uses neither and says so: delete one of them in the
  program that manages your keyring.
- When the keyring is locked, the keyring asks you for its password with its own prompt. If you dismiss the prompt,
  charly says that the keyring is locked.
- The keyring has to be on the session bus that systemd opens for you, `/run/user/<uid>/bus`. On a machine without a
  desktop, no keyring may be running there, and charly then says that the driver is unavailable.

Full reference: https://opencharly.ai/reference/plugin/github-com-opencharly-plugin-secret-service/plugin-secret-service/

## OpenCharly

- Documentation: https://opencharly.ai
- Development happens in the [opencharly/opencharly](https://github.com/opencharly/opencharly) umbrella: its README is the development setup, its `AGENTS.md` is the rulebook.
- Issues: file them in this repository, through the org issue form.
