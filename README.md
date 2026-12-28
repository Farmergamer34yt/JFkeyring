# JFkeyring

A self-hosted vault for recovery keys and backup codes, with a private encrypted vault for each person.

GitHub Actions builds the Docker image on every push to `main` and once a week, and publishes it to `ghcr.io/farmergamer34yt/jfkeyring`.

## Run it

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
- Do not commit keys, backups or `.env` files.
- Keep port 8443 off the public internet. Use a VPN for remote access.
- Save your vault recovery code outside the vault, and download a backup from Account.
