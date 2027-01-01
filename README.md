<img src="public/icon.png" width="96" alt="">

# JFkeyring

[![Build](https://github.com/Farmergamer34yt/JFkeyring/actions/workflows/build.yml/badge.svg)](https://github.com/Farmergamer34yt/JFkeyring/actions/workflows/build.yml)

A self-hosted vault for recovery keys, backup codes and authenticator sign-in codes, with a private encrypted vault for each person.

![An entry in JFkeyring](docs/vault.png)

- **Accounts for everyone.** People create their own from the sign-in page, or you can switch that off and send invite links instead.
- **Separate vaults** for each person. The panel never shows anyone else's keys, not even to the admin.
- **Encrypted in the browser**, before anything reaches the server.
- **Import the exact files** you were given, such as PDFs, key files and screenshots. They come back byte for byte. Up to 25 MB each.
- **Sign-in codes, like an authenticator app.** Paste a setup key or an `otpauth://` link and JFkeyring shows the current 6-digit code.
- **Tick off backup codes** as you use them. The home page lists accounts that are running low.
- **Trash.** Deleted entries can be restored for 30 days.
- **Pin** the entries you use most, and press `/` to search.
- **Locks itself** after 1, 5, 10 or 30 minutes, and can sign you out on every device.
- **Encrypted backups** and a recovery code for a forgotten password.

![A live sign-in code in JFkeyring](docs/codes.png)

## Install on ZimaOS or CasaOS

If this repository and its package are public:

```bash
curl -fsSL https://raw.githubusercontent.com/Farmergamer34yt/JFkeyring/main/zimaos-install.sh | sudo bash
```

If they are private, run these from this folder on your own computer. Replace `you@SERVER_IP` with your server sign-in:

```bash
scp zimaos-install.sh you@SERVER_IP:/tmp/
ssh -t you@SERVER_IP "sudo docker login ghcr.io -u Farmergamer34yt && sudo bash /tmp/zimaos-install.sh"
```

The sign-in asks for a GitHub token (classic) that has only the `read:packages` scope.

The installer prints a private link for creating the admin account. The app runs at `https://SERVER_IP:8444`. Run the installer again to update. Vaults are kept.

## How it works

```
Browser                                        Server
password ── PBKDF2, 600,000 rounds ── HKDF ─┬─ sign-in proof ───► stored as a scrypt hash
                                            └─ wrapping key
                                                   │ unlocks
entries and files ── AES-256-GCM ◄── random vault key
        └─ encrypted ───────────────────────────────────────────► SQLite
```

Each person has one random vault key. It is stored only after being encrypted, once with their password and once with their recovery code, so changing a password does not re-encrypt the vault. Each encrypted entry is tied to its own ID, so the server cannot swap one for another.

The server is one file, `server.js`, with no npm packages. The web page has none either.

## Tests

Needs Node.js 22.13 or newer.

```bash
node --test tests/*.mjs
```

They check sign-in codes against the official RFC 6238 examples, and run the real server to check accounts, private vaults, files and sign-out. GitHub runs them before it publishes an image.

## Builds

GitHub Actions builds the Docker image on every push to `main` and once a week, and publishes it to `ghcr.io/farmergamer34yt/jfkeyring`.

## Run it on a Mac or another server

On this computer, from this folder:

```bash
bash install.sh
```

On a server that has Docker:

```bash
ssh you@server 'bash -s' < install.sh
```

The installer downloads the finished image, starts it and prints a link for creating the admin account. Run it again to update. Accounts and keys are kept.

If this repository is private, the server needs to sign in once with a GitHub token (classic) that has only the `read:packages` scope:

```bash
docker login ghcr.io -u Farmergamer34yt
```

Options go before `bash`: `PORT=9443`, `BIND=127.0.0.1` (this computer only), `DIR=/some/folder`.

## Security

- Entries are encrypted in the browser with AES-256-GCM. The server stores only encrypted entries, plus usernames and entry counts.
- Anyone who can change this repository or the server can change the code your browser runs. Protect both with two-factor sign-in.
- Anyone who can open the page can create an account while sign-up is on. Turn it off under **People** if you want invite links only. Each account can store up to 500 MB of files.
- If you keep an account's sign-in codes here as well as its password or backup codes, anyone who opens your vault has both. For your most important accounts, keep them apart.
- Backups do not include entries in the trash.
- Do not commit keys, backups or `.env` files.
- Keep the app off the public internet. Use a VPN for remote access.
- Save your vault recovery code outside the vault, and download a backup from Account.
