### CLI AutoDNS Records

Requires Python 3 and the packages in `requirements.txt`. Copy `.env.example` to `.env` and enter your username and password. If TOTP is enabled for the account, also set `AUTODNS_TOTP_SECRET`; otherwise, remove the entry or leave it empty. The TOTP secret is the Base32 key, not the current one-time code. The system clock must be correct when using TOTP. Keep `.env` confidential.

```bash
python3 -m pip install -r autodns/requirements.txt
cp autodns/.env.example autodns/.env
chmod 600 autodns/.env
```

### Protecting the configuration

The configuration must be a regular file with exactly `0600` permissions, including when using `--env`. Symbolic links are not supported. Encryption is optional: until you run the following command, `.env` remains plaintext.

After entering your settings, encrypt the file in place:

```bash
python3 autodns/autodns.py --encrypt-config
```

This replaces `.env` with an encrypted version of its **entire contents**, including the username, password, TOTP secret, context, and comments. The file keeps the same name and `0600` permissions. The command prompts for a passphrase and asks you to confirm it; input is not echoed.

For subsequent commands, enter the same passphrase when prompted:

```bash
python3 autodns/autodns.py example.com www A --get
```

The configuration is decrypted in memory for use; it remains encrypted on disk. A plaintext configuration does not require a passphrase. For a different configuration file, pass `--env PATH` both when encrypting and when using it.

Alternatively, provide the same non-empty passphrase through `SECURE` instead of the prompt:

```bash
SECURE='your-passphrase' python3 autodns/autodns.py --encrypt-config
SECURE='your-passphrase' python3 autodns/autodns.py example.com www A --get
```

Use a strong, unique passphrase. Environment variables may be visible to other processes, and literal commands may be stored in shell history. Encryption uses Fernet with a random salt and a key derived using scrypt; hashing alone cannot recover credentials for API authentication. If the passphrase is lost, the encrypted configuration cannot be recovered. Previous plaintext copies and backups are not erased, and credentials are not protected in memory while the script runs. To change credentials, recreate a protected plaintext `.env` and encrypt it again.

### Usage

```bash
python3 autodns/autodns.py example.com www A 192.0.2.1
python3 autodns/autodns.py example.com www AAAA 2001:db8::1 --ttl 300
python3 autodns/autodns.py example.com verify TXT 'example=value'
python3 autodns/autodns.py example.com alias CNAME target.example.com.
python3 autodns/autodns.py example.com verify TXT --get
python3 autodns/autodns.py example.com verify TXT --get --debug
python3 autodns/autodns.py example.com alias CNAME --get --human
```

The name is relative to the zone or a fully qualified name within the zone. `--get` outputs all matching records with name, TTL, type, and value; if there are no matches, the exit code is `1`. Each change request replaces all existing records with the same name and type with exactly the specified value; other types and names remain unchanged. This particularly affects TXT records with multiple values. Identical records are not changed. Apex records (`@` or the zone itself) are not supported because AutoDNS can manage the main IP separately. The system nameserver required for changes is automatically taken from the zone response and is not changed.

The live system is used with context `4`. `AUTODNS_CONTEXT` in `.env` sets the context. Use `--env PATH` to select a different configuration file. Values containing special characters in `.env` are best enclosed in single quotes. The AutoDNS API may reject changes or report them asynchronously; such a response is not reported as a success. DNS propagation may take additional time. A CNAME cannot coexist with other record types of the same name; such conflicts must be resolved beforehand.

By default, output is a JSON object on stdout: `status` is `success` or `error`. When reading, `result` contains a list with `name`, `ttl` (a number or `null`), `type`, and `value`; for changes, it contains `changed` (a Boolean). On errors, `result` is `null` and `message` describes the error. Use `--human` for human-readable output; errors are then written to stderr. Exit codes remain unchanged: `0` for success, `1` for runtime errors or no matches, and `2` for invalid arguments. Debug output remains on stderr.

`--debug` outputs the API URL, request without the authentication block, HTTP status, and server response to stderr. This also reveals detailed messages behind a general error such as `E00000`. Known credentials and the current TOTP code are redacted where possible; the output may still contain confidential DNS data or secrets encoded differently. Always review it and remove sensitive information before sharing.

## Documentation InternetX/Autodns:

* [Authentication](https://help.internetx.com/en/api/core-authentication)
* [Zone Info](https://help.internetx.com/en/api/core-zone-info)
* [Zone Update Bulk](https://help.internetx.com/en/api/core-zone-update-bulk).