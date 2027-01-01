#!/usr/bin/env python3
"""Create or update an AutoDNS resource record."""

import argparse
import base64
import binascii
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import shlex
import stat
import struct
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from xml.etree import ElementTree
from xml.sax.saxutils import escape

from cryptography.fernet import Fernet, InvalidToken


__version__ = "20261231"
AUTODNS_URL = "https://gateway.autodns.com"
ENCRYPTED_PREFIX = "AUTODNS_ENCRYPTED_V1:"


def read_secure_file(path):
    """Read a regular configuration file only when its permissions are 0600."""
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "r", encoding="utf-8") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError("Configuration file must be a regular file with permissions 0600")
        return file.read()


def config_password(confirm=False):
    """Read the encryption passphrase from the environment or terminal."""
    password = os.environ.get("SECURE")
    if password is None:
        password = getpass.getpass("Configuration passphrase: ")
        if confirm and password != getpass.getpass("Confirm passphrase: "):
            raise ValueError("Passphrases do not match")
    if not password:
        raise ValueError("Configuration passphrase must not be empty")
    return password


def config_cipher(password, salt):
    """Derive a Fernet key from a passphrase and a random salt using scrypt."""
    key = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return Fernet(base64.urlsafe_b64encode(key))


def decrypt_config(content):
    """Decrypt and authenticate an encrypted configuration."""
    try:
        salt_text, token = content[len(ENCRYPTED_PREFIX):].strip().split(":", 1)
        salt = base64.b64decode(salt_text, altchars=b"-_", validate=True)
        if len(salt) != 16:
            raise ValueError("Invalid salt")
        return config_cipher(config_password(), salt).decrypt(token.encode("ascii")).decode("utf-8")
    except (ValueError, UnicodeError, binascii.Error, InvalidToken) as exc:
        raise ValueError(
            "Unable to decrypt configuration: incorrect passphrase or invalid data"
        ) from exc


def encrypt_config(path):
    """Encrypt an existing configuration atomically, retaining private permissions."""
    content = read_secure_file(path)
    if content.startswith(ENCRYPTED_PREFIX):
        raise ValueError("Configuration is already encrypted")
    salt = os.urandom(16)
    token = config_cipher(config_password(confirm=True), salt).encrypt(
        content.encode("utf-8")).decode("ascii")
    encrypted = (
        ENCRYPTED_PREFIX + base64.urlsafe_b64encode(salt).decode("ascii") + ":" + token + "\n"
    )
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         delete=False) as file:
            temporary = file.name
            os.fchmod(file.fileno(), 0o600)
            file.write(encrypted)
            file.flush()
            os.fsync(file.fileno())
        if not isinstance(temporary, str):
            raise ValueError("Temporary configuration file has no valid name")
        os.replace(temporary, path)
    finally:
        if isinstance(temporary, str) and os.path.exists(temporary):
            os.unlink(temporary)


def load_config(path):
    """Read AutoDNS credentials and settings from an env file."""
    values = {}
    content = read_secure_file(path)
    if content.startswith(ENCRYPTED_PREFIX):
        content = decrypt_config(content)
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep:
            raise ValueError("Invalid entry in .env file")
        parts = shlex.split(value, comments=True)
        values[key.strip()] = " ".join(parts)
    required = ("AUTODNS_USER", "AUTODNS_PASSWORD")
    missing = [key for key in required if not values.get(key)]
    if missing:
        raise ValueError("Missing settings in .env: " + ", ".join(missing))
    return values


def totp(secret, timestamp=None):
    """Generate a six-digit TOTP for the supplied Base32 secret."""
    secret = "".join(secret.split()).upper().rstrip("=")
    try:
        key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    except (ValueError, TypeError) as exc:
        raise ValueError("Invalid TOTP secret") from exc
    if not key:
        raise ValueError("Invalid TOTP secret")
    counter = int(time.time() if timestamp is None else timestamp) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 15
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7fffffff
    return f"{number % 1000000:06d}"


def add_text(parent, tag, value):
    """Append a text element to an XML parent."""
    ElementTree.SubElement(parent, tag).text = str(value)


def debug_response(config, token, label, content):
    """Print diagnostic information with known credentials redacted."""
    if not config.get("_debug"):
        return
    text = content.decode("utf-8", errors="replace") if isinstance(content, bytes) else str(content)
    secrets = (config["AUTODNS_USER"], config["AUTODNS_PASSWORD"],
               config.get("AUTODNS_TOTP_SECRET") or "", token)
    for sensitive in secrets:
        variants = (escape(sensitive, {'"': '&quot;', "'": '&apos;'}),
                    escape(sensitive), sensitive)
        for variant in variants:
            if variant:
                text = text.replace(variant, "[redacted]")
    print(f"Debug: {label}: {text}", file=sys.stderr)


def check_response(result):
    """Reject API responses containing errors or non-success statuses."""
    statuses = result.findall(".//status")
    if not statuses:
        raise ValueError("AutoDNS response contains no status")
    for status in statuses:
        status_type = (status.findtext("type") or "").lower()
        if status_type != "success":
            code = status.findtext("code", "unknown")
            text = status.findtext("text", "No details")
            raise ValueError(f"AutoDNS status {code} ({status_type}): {text}")
    for msg in result.findall(".//msg"):
        if ((msg.findtext("type") or "").lower() == "error"
                or (msg.findtext("code") or "").startswith("E")):
            code = msg.findtext("code", "")
            text = msg.findtext("text", "")
            raise ValueError(f"AutoDNS error: {code} {text}")


def request_api(config, url, context, task):
    """Send an authenticated XML task and validate the response."""
    root = ElementTree.Element("request")
    auth = ElementTree.SubElement(root, "auth")
    secret = config.get("AUTODNS_TOTP_SECRET") or ""
    token = totp(secret) if secret else ""
    for key, value in (("user", config["AUTODNS_USER"]),
                       ("password", config["AUTODNS_PASSWORD"]),
                       ("context", context)):
        add_text(auth, key, value)
    if token:
        add_text(auth, "token", token)
    root.append(task)
    debug_response(config, token, "URL", url)
    debug_response(config, token, "Request (without authentication)",
                   ElementTree.tostring(task, encoding="unicode"))
    request = Request(url, data=ElementTree.tostring(root, encoding="utf-8", xml_declaration=True),
                      headers={"Content-Type": "application/xml"}, method="POST")
    try:
        with urlopen(request, timeout=30) as response:
            debug_response(config, token, "HTTP status", getattr(response, "status", "unknown"))
            body = response.read()
    except HTTPError as exc:
        debug_response(config, token, "HTTP status", exc.code)
        if config.get("_debug"):
            debug_response(config, token, "HTTP error response", exc.read())
        raise
    debug_response(config, token, "Response", body)
    result = ElementTree.fromstring(body)
    check_response(result)
    return result


def relative_name(name, zone):
    """Convert a name in the zone to its relative form."""
    absolute = name.endswith(".")
    name = name.rstrip(".").lower()
    zone = zone.rstrip(".").lower()
    if name in ("", "@", zone):
        return ""
    if name.endswith("." + zone):
        return name[:-(len(zone) + 1)]
    if absolute:
        raise ValueError("Record is outside the zone")
    return name


# Keep the existing positional API for callers of this module.
# pylint: disable-next=too-many-arguments
def get_records(config, url, context, zone_name, name, record_type):
    """Read a zone and return records matching its name and type."""
    relative = relative_name(name, zone_name)
    if not relative:
        raise ValueError("Zone apex is not supported; the main IP can be managed separately")
    task = ElementTree.Element("task")
    add_text(task, "code", "0205")
    zone = ElementTree.SubElement(task, "zone")
    add_text(zone, "name", zone_name)
    response = request_api(config, url, context, task)
    zones = response.findall("./result/data/zone")
    if (len(zones) != 1 or
            (zones[0].findtext("name") or "").rstrip(".").lower() != zone_name.rstrip(".").lower()):
        raise ValueError("The requested zone was not uniquely identified")
    records = [rr for rr in zones[0].findall("rr")
               if (rr.findtext("type") or "").upper() == record_type
               and relative_name(rr.findtext("name", ""), zone_name) == relative]
    return zones[0], records


# pylint: disable-next=too-many-arguments
def update_record(config, url, context, zone_name, name, record_type, value, ttl):
    """Replace matching records with one value, unless already identical."""
    relative = relative_name(name, zone_name)
    if not relative:
        raise ValueError("Zone apex is not supported; the main IP can be managed separately")
    if record_type in ("A", "AAAA"):
        address = ipaddress.ip_address(value)
        if address.version != (4 if record_type == "A" else 6):
            raise ValueError("IP address does not match the record type")
        value = str(address)
    if not value:
        raise ValueError("Record value must not be empty")
    if ttl <= 0:
        raise ValueError("TTL must be greater than 0")

    zone_data, existing = get_records(config, url, context, zone_name, name, record_type)
    if (len(existing) == 1 and existing[0].findtext("value") == value
            and existing[0].findtext("ttl") == str(ttl)):
        return False
    nameserver = zone_data.findtext("system_ns")
    if not nameserver:
        raise ValueError("Zone response has no system nameserver for the update")
    task = build_update_task(zone_name, nameserver, existing, (relative, ttl, record_type, value))
    request_api(config, url, context, task)
    return True


def build_update_task(zone_name, nameserver, existing, fields):
    """Build a bulk update task preserving the details of removed records."""
    task = ElementTree.Element("task")
    add_text(task, "code", "0202001")
    default = ElementTree.SubElement(task, "default")
    for record in existing:
        remove = ElementTree.SubElement(default, "rr_rem")
        for field in ("name", "ttl", "type", "value"):
            field_value = record.findtext(field)
            if field_value is not None:
                add_text(remove, field, field_value)
    add = ElementTree.SubElement(default, "rr_add")
    for field, field_value in zip(("name", "ttl", "type", "value"), fields):
        add_text(add, field, field_value)
    zone = ElementTree.SubElement(task, "zone")
    add_text(zone, "name", zone_name)
    add_text(zone, "system_ns", nameserver)
    return task


class ArgumentParser(argparse.ArgumentParser):
    """Report argument errors in the selected output format."""

    def error(self, message):
        """Print an error in the selected output format and exit."""
        if "--human" not in sys.argv[1:sys.argv.index("--") if "--" in sys.argv else None]:
            print_json("error", None, message)
            self.exit(2)
        super().error(message)


def print_json(status, result, message=None):
    """Print a JSON response, optionally including an error message."""
    response = {"status": status, "result": result}
    if message is not None:
        response["message"] = message
    print(json.dumps(response, ensure_ascii=False))


def print_records(records, json_output):
    """Print matching records and return the appropriate exit code."""
    if not records:
        if json_output:
            print_json("error", None, "No matching record found.")
        else:
            print("No matching record found.", file=sys.stderr)
        return 1
    if json_output:
        result = []
        for record in records:
            ttl = record.findtext("ttl") or ""
            result.append({"name": record.findtext("name", ""),
                           "ttl": int(ttl) if ttl.isdigit() else None,
                           "type": record.findtext("type", ""),
                           "value": record.findtext("value", "")})
        print_json("success", result)
    else:
        for record in records:
            print("\t".join(record.findtext(field, "")
                            for field in ("name", "ttl", "type", "value")))
    return 0


def parse_args():
    """Parse and validate command-line arguments."""
    parser = ArgumentParser(description=f"Read, create or update an AutoDNS record v{__version__}",
                            allow_abbrev=False)
    parser.add_argument("zone", help="DNS zone, e.g. example.com")
    parser.add_argument("name", help="Relative record name or full name within the zone")
    parser.add_argument("type", type=str.upper, choices=("A", "AAAA", "TXT", "CNAME"))
    parser.add_argument("value", nargs="?", help="Record value (not used with --get)")
    parser.add_argument("--get", action="store_true",
                        help="Read matching records instead of updating")
    parser.add_argument("--ttl", type=int, default=86400,
                        help="Record time-to-live (TTL) in seconds")
    parser.add_argument("--debug", action="store_true", help="Print diagnostics to stderr")
    parser.add_argument("--human", action="store_true", help="Print human-readable results")
    parser.add_argument("--env", type=Path, default=Path(__file__).with_name(".env"))
    args = parser.parse_args()
    if args.get and args.value is not None:
        parser.error("A value must not be specified with --get")
    if not args.get and args.value is None:
        parser.error("A value is required to create or update a record")
    return args


def main():
    """Run the command-line interface."""
    if "--encrypt-config" in sys.argv[1:]:
        parser = ArgumentParser(description="Encrypt an AutoDNS configuration file")
        parser.add_argument("--encrypt-config", action="store_true", required=True)
        parser.add_argument("--env", type=Path, default=Path(__file__).with_name(".env"))
        parser.add_argument("--human", action="store_true")
        args = parser.parse_args()
        try:
            encrypt_config(args.env)
        except (OSError, ValueError, EOFError) as exc:
            if args.human:
                print(f"Error: {exc}", file=sys.stderr)
            else:
                print_json("error", None, str(exc))
            return 1
        if args.human:
            print("Configuration encrypted.")
        else:
            print_json("success", {"encrypted": True})
        return 0
    args = parse_args()
    try:
        config = load_config(args.env)
        config["_debug"] = args.debug
        context = config.get("AUTODNS_CONTEXT") or "4"
        url = AUTODNS_URL
        if args.get:
            _, records = get_records(config, url, context, args.zone, args.name, args.type)
            return print_records(records, not args.human)
        changed = update_record(config, url, context, args.zone, args.name,
                                args.type, args.value, args.ttl)
    except (OSError, ValueError, EOFError, URLError, ElementTree.ParseError) as exc:
        if not args.human:
            print_json("error", None, str(exc))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 1
    if not args.human:
        print_json("success", {"changed": changed})
    else:
        print("Record created or updated." if changed else "Record is already up to date.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
