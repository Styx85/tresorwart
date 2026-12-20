<p align="center">
  <img src="data/icons/hicolor/scalable/apps/io.github.Styx85.Tresorwart.svg" width="128" height="128" alt="Tresorwart icon">
</p>

<h1 align="center">Tresorwart</h1>

*[Deutsch](README.de.md)*

A GNOME app that keeps your password vaults healthy. It reads **Bitwarden** (US/EU cloud),
**Vaultwarden** (self-hosted) and **KeePass files** (KeePassXC, `.kdbx`), runs locally and needs no
server of its own. You can keep several accounts side by side. The interface is in English and German.

> **Status: early version.** The checks are well tested. Writing to vaults (import, replace, clean up)
> is tested too, but has not seen much everyday use yet. Back up your vault before you try it.

![Overview](docs/bilder/2-uebersicht-en.png)

## What it does

- **Health check:** passwords found in data breaches (Have I Been Pwned), weak passwords (zxcvbn),
  reused passwords, duplicate entries (same site and user), passwords not changed for a long time, and
  unencrypted `http://` addresses. Every entry gets a traffic light; sorted by site, sites with several
  entries are grouped under their own heading.
- **Improvements:** where 2FA or a passkey is possible but not stored in the vault. Important accounts
  (banks, mail, Google, government) come first.
- **Change password:** opens `https://<site>/.well-known/change-password` and puts a new random
  password on the clipboard for 30 seconds.

![Entry details](docs/bilder/3-eintrag-en.png)

- **Compare other stores:** reads Firefox/LibreWolf, Chromium/Chrome/Brave/Vivaldi/Edge and the GNOME
  Keyring. It shows what is missing from the vault, where a browser has a newer or an outdated
  password, what is identical, and which duplicates the vault has. While reading, only a check value
  and the strength of each password are kept. Browser files are read from a copy in memory.

![Other stores](docs/bilder/4-andere-speicher-en.png)

- **Main vault and transfer:** under “Other Stores” you pick one account as the main vault. That can
  be a Bitwarden/Vaultwarden account, a KeePass file, a Firefox or Chrome/Chromium profile, or the GNOME
  Keyring. You can then:
  - import missing logins one by one, a selection, or all at once
  - let newer passwords replace the old one, one by one, a selection, or all at once (the old password
    stays in the history)
  - merge duplicates, with a side-by-side comparison and a choice wherever fields differ
  - tidy up folders (Bitwarden, KeePass): suggestions for entries without a folder, based on rules you
    can edit, and removal of empty folders

  A preview shows every change before anything is written, and only then is the password read fresh
  from its source. Browsers are only written to while they are closed, and only address, username and
  password are stored there. “Undo” works until you lock the app, but never across changes someone
  else made in the meantime. Deleted entries go to the trash.
- **Clean up:** three steps per store: import what is missing, import newer passwords, then delete what
  is stored exactly the same way in the main vault (optionally outdated logins too). In KeePass you can
  instead move it to a group of your choice. Whatever stays is listed with the reason. A fourth step
  retires a browser as a password store for good: you decide for each leftover whether to keep it (as an
  entry in the main vault) or delete it, then the browser's saved passwords are emptied. Browsers are only
  cleaned while they are closed, always with a backup first and with “Undo”.

![Comparison result](docs/bilder/5-ergebnis-en.png)

![Merging duplicates](docs/bilder/6-zusammenfuehren-en.png)

![Sorting into folders](docs/bilder/7-ordner-en.png)

## Installation

The commands are for Arch Linux; on other distributions install the same packages under their names
there (GTK 4, libadwaita, PyGObject, requests, zxcvbn, Bitwarden CLI).

```sh
sudo pacman -S bitwarden-cli python-zxcvbn      # once; GTK 4, libadwaita, PyGObject, requests come with GNOME
sudo pacman -S python-pykeepass                 # only for KeePass files
sudo pacman -S pcsclite ccid && sudo systemctl enable --now pcscd.socket   # only for a USB key
./install.sh                                    # no sudo: ~/.local/bin/tresorwart + app menu entry
```

Then start “Tresorwart” from the app menu (right-click → “Demo” for made-up entries), or:

```sh
tresorwart                 # last used account; more accounts via the accounts button at the top left
tresorwart --demo          # made-up entries, no vault at all
tresorwart --profil NAME   # development/testing only: exactly this account, separate instance
```

![Locked](docs/bilder/1-gesperrt-en.png)

On first start, choose “Set Up Account”, pick a provider (Bitwarden US, Bitwarden EU or self-hosted,
e.g. Vaultwarden, optionally with your own certificate authority under “Advanced”) and sign in once.
After that you only need the master password.

Sign-in methods (limits of the Bitwarden CLI):

| Second factor | Sign-in in Tresorwart |
|---|---|
| none | master password only |
| Authenticator app (TOTP) | + authenticator app |
| E-mail | + code by e-mail (leave it empty first → the code is sent, then enter it) |
| YubiKey OTP | + YubiKey (OTP) |
| passkey/FIDO2 only, Duo – or Bitwarden asks to confirm a “new device” by e-mail | API key (web vault → Settings → Security → Keys); you still unlock with the master password |

**KeePass files:** choose the file and optionally a key file; unlock with the master password (or
only the key file). Tresorwart forgets the master password after opening and re-reads the file when
KeePassXC or a sync changes it. Recycle bin and templates are not counted. Field references, TOTP
(KeePassXC and KeePass 2) and KeePassXC passkeys are recognised. Files with YubiKey challenge-response
are not supported yet.

**USB key (experimental):** a Nitrokey 3 or YubiKey 5 can open the app by being plugged in, without a touch
or PIN; removing it locks the app. Turn it on when unlocking. The master password is then stored encrypted
on this computer, and whoever holds both the computer and the key can open the vault. The master password
always keeps working. A YubiKey needs slot 2 set up once:
`ykman otp chalresp --generate 2`. Not yet tested with real hardware.

## Verify a download

Each release on GitHub carries a wheel, the source archive and `SHA256SUMS`. GitHub Actions builds
them from the tagged commit twice and only publishes if both builds are byte-identical; it also
signs a build provenance attestation (who built what from which commit). To check a download:

```sh
gh release download v0.4.3 -R Styx85/tresorwart
sha256sum -c SHA256SUMS
gh attestation verify tresorwart-0.4.3-py3-none-any.whl -R Styx85/tresorwart \
    --signer-workflow Styx85/tresorwart/.github/workflows/release.yml
gh attestation verify tresorwart-0.4.3.tar.gz -R Styx85/tresorwart \
    --signer-workflow Styx85/tresorwart/.github/workflows/release.yml
```

You can rebuild it yourself and compare: unpack the source archive (or check out the tag), install
the pinned tools with `pip install --require-hashes --no-deps -r build-requirements.txt` and run
`./paket-bauen.sh` – it builds twice and prints the same `SHA256SUMS`. Releases are built on Ubuntu
24.04 with Python 3.13; another Python or zlib build (e.g. zlib-ng) can compress the wheel differently.

The wheel works with `pipx install --system-site-packages tresorwart-0.4.3-py3-none-any.whl` (GTK,
libadwaita and PyGObject come from the system); `./install.sh` from a checkout remains the easiest way
to get the app menu entry.

## Security

- **Vault access only through the official Bitwarden CLI.** `bw serve` runs as a child process over a
  private socket pair (`--hostname fd+connected://N`): no open port, no socket file. The master password
  only travels over that connection to `bw` (for the one-time sign-in through an environment variable of
  the child process), never on the command line, never to disk.
- **No plain-text passwords kept:** when reading, only SHA-1 (for HIBP and reuse detection) and the
  strength are computed per password, then the list is cleared. No logs with content.
- **Before writing,** the app checks that the target still holds the password it read (otherwise it
  stops and asks you to re-read), never touches entries that belong to a Bitwarden organisation, and
  writes files atomically. Backups are deleted after 30 days.
- **Automatic lock** on screen lock, suspend, 5 minutes of system idle or 15 minutes without using the
  app (profile file: `leerlauf_minuten`, `app_leerlauf_minuten`). Locking also clears the clipboard if it
  still holds the generated password.
- **Network only to:** the account's server (through `bw`), `api.pwnedpasswords.com` (only 5 characters
  of the SHA-1, with `Add-Padding`), `api.2fa.directory` and `passkeys-api.2fa.directory` (public lists,
  cached for a week in `~/.cache/tresorwart`).
- **Files:** `~/.config/tresorwart/profile/<account>.json` (server, e-mail, sign-in method, CA path, hidden
  2FA hints as entry IDs – nothing secret), `~/.local/share/tresorwart/<account>/bw` (encrypted state of
  `bw`, mode 700). “Remove Account From Tresorwart” signs out and deletes both; the vault on the server is not touched.

Limits: Python cannot reliably overwrite memory, so passwords sit briefly in the process memory while
reading. “2FA in the vault” means a TOTP or passkey is stored in the entry; whether 2FA is active
elsewhere (SMS, the provider's own app) Tresorwart cannot see – there is a switch “2FA Is Active Outside
the Vault” for that. During the one-time sign-in, the e-mail address and the 6-digit 2FA code (if any)
briefly appear on the command line of `bw login`; other local users could see them with `ps`, and the
code is worthless afterwards.

## Translations

The interface uses gettext (domain `tresorwart`). The source strings are German; English is in
`po/en.po`. The language follows the system setting (`LANGUAGE`, `LANG`); for a language without a
translation Tresorwart shows English.

- Try it: `LANGUAGE=en tresorwart`
- Collect new strings and compile translations: `po/aktualisieren.sh`
- New language: `msginit -i po/tresorwart.pot -l fr -o po/fr.po`, translate, add the language to
  `po/LINGUAS`, run `po/aktualisieren.sh`.
- In code: `tr("…")`, plurals `ntr("{n} Eintrag", "{n} Einträge", n).format(n=n)`, always named
  placeholders. The functions are called `tr`/`ntr` instead of `_` because `_` is often a throwaway
  parameter in the code.

## Development

```sh
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q    # tests (no network, no vault)
python3 -m tresorwart --demo
```

Tests that write to a real server should only ever run against a throwaway Vaultwarden (for example a
container on localhost) with made-up entries – never against your own vault.
For development, `TRESORWART_BW_DATEN` points to a different `bw` data directory (only together with
`--profil`; such accounts live separately under `…/tresorwart/entwicklung` and never show up in the
account list).

## Sources

2FA data from the [2FA Directory](https://2fa.directory/) by [2factorauth](https://github.com/2factorauth/)
(MIT licence); passkey data from [passkeys.2fa.directory](https://passkeys.2fa.directory/).
Breaches: [Have I Been Pwned – Pwned Passwords](https://haveibeenpwned.com/Passwords).

## Licence

GPL-3.0-or-later, see [LICENSE](LICENSE).
