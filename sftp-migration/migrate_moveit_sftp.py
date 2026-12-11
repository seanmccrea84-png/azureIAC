#!/usr/bin/env python3
"""
Migrate MOVEit Transfer SFTP users/folders/permissions to Azure Storage SFTP.

Reads a CSV extract from MOVEit (one row per user + folder + permission set),
then, against an existing storage account that already has SFTP enabled:

  1. creates blob containers derived from the MOVEit folder paths
  2. (optionally) creates the sub-directories inside those containers
  3. creates / updates SFTP local users with
       - container permission scopes mapped from MOVEit folder permissions
       - SSH public keys (directly from the extract, or resolved from a
         thumbprint/fingerprint against a folder of exported .pub files)
       - an Azure-generated SSH password where password auth is required
  4. writes an output CSV of users, login names, passwords and key fingerprints
     (and optionally stores passwords in Azure Key Vault)

Run with --dry-run first to see the plan without touching Azure.
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import logging
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

log = logging.getLogger("moveit2azure")

# --------------------------------------------------------------------------- #
# Input parsing
# --------------------------------------------------------------------------- #

# Accepted header names (case/space/underscore insensitive) for each field.
COLUMN_ALIASES = {
    "username": ["username", "user", "userid", "login", "loginname"],
    "folder": ["folder", "folderpath", "path", "directory", "fullpath"],
    "permissions": ["permissions", "permission", "rights", "access"],
    "auth_method": ["authmethod", "authentication", "authtype", "auth"],
    "ssh_public_key": ["sshpublickey", "publickey", "sshkey", "key"],
    "ssh_fingerprint": ["sshfingerprint", "fingerprint", "thumbprint", "sshthumbprint", "keyfingerprint"],
    "home_folder": ["homefolder", "ishome", "home", "defaultfolder"],
    "full_name": ["fullname", "realname", "name", "displayname"],
    "email": ["email", "emailaddress", "mail"],
}
REQUIRED_COLUMNS = ("username", "folder", "permissions")

# MOVEit permission names -> Azure SFTP local-user permission letters.
#   r = read, w = write, d = delete, l = list, c = create
PERMISSION_MAP = {
    "read": "r", "download": "r",
    "write": "wc", "upload": "wc", "create": "c",
    "delete": "d",
    "list": "l", "listfiles": "l", "listfolders": "l",
    "admin": "rwdlc", "full": "rwdlc", "fullcontrol": "rwdlc", "all": "rwdlc",
    # MOVEit-only concepts with no Azure SFTP equivalent
    "notify": "", "subfolders": "", "addsubfolders": "", "none": "",
}
PERMISSION_ORDER = "rwdlc"  # Azure is happy with any order; keep output stable


def _norm_header(h: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (h or "").lower())


@dataclass
class ExtractRow:
    line: int
    username: str
    folder: str
    permissions: str
    auth_method: str = ""
    ssh_public_key: str = ""
    ssh_fingerprint: str = ""
    home_folder: str = ""
    full_name: str = ""
    email: str = ""


def load_extract(path: Path) -> list[ExtractRow]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        sample = fh.read(4096)
        fh.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(fh, dialect=dialect)
        header_map: dict[str, str] = {}
        for raw in reader.fieldnames or []:
            n = _norm_header(raw)
            for fld, aliases in COLUMN_ALIASES.items():
                if n in aliases and fld not in header_map:
                    header_map[fld] = raw
        missing = [c for c in REQUIRED_COLUMNS if c not in header_map]
        if missing:
            raise SystemExit(
                f"Extract {path} is missing required column(s): {', '.join(missing)}. "
                f"Found headers: {reader.fieldnames}"
            )
        rows = []
        for i, rec in enumerate(reader, start=2):
            vals = {f: (rec.get(src) or "").strip() for f, src in header_map.items()}
            if not vals.get("username") or not vals.get("folder"):
                if any(v for v in rec.values() if v):
                    log.warning("Line %d: skipped (no username or folder)", i)
                continue
            rows.append(ExtractRow(line=i, **vals))
    log.info("Loaded %d row(s) from %s", len(rows), path)
    return rows


def map_permissions(raw: str) -> str:
    """'Read;Write;List' or 'rwl' or 'Read, Delete' -> Azure letters (e.g. 'rwlc')."""
    raw = (raw or "").strip()
    if not raw:
        return ""
    letters: set[str] = set()
    if re.fullmatch(r"[rwdlcRWDLC]+", raw) and raw.lower() not in PERMISSION_MAP:
        letters.update(raw.lower())
    else:
        for token in re.split(r"[;,|/+ ]+", raw):
            t = _norm_header(token)
            if not t:
                continue
            if t not in PERMISSION_MAP:
                raise ValueError(f"Unknown permission '{token}'")
            letters.update(PERMISSION_MAP[t])
    return "".join(p for p in PERMISSION_ORDER if p in letters)


def parse_auth_method(raw: str, has_key: bool) -> tuple[bool, bool]:
    """Return (use_password, use_ssh_key). Blank = key if one was supplied, else password."""
    t = _norm_header(raw)
    if not t:
        return (not has_key, has_key)
    is_pw = "password" in t or t in ("pw", "pwd", "pass")
    is_key = any(k in t for k in ("key", "cert", "thumbprint", "fingerprint", "publickey"))
    if "both" in t or (is_pw and is_key):
        return True, True
    if is_pw:
        return True, False
    if is_key:
        return False, True
    raise ValueError(f"Unrecognised auth method '{raw}'")


def _truthy(v: str) -> bool:
    return _norm_header(v) in ("y", "yes", "true", "1", "x", "home", "default")


# --------------------------------------------------------------------------- #
# SSH keys / fingerprints
# --------------------------------------------------------------------------- #

SSH_KEY_RE = re.compile(
    r"^(ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521)\s+([A-Za-z0-9+/=]+)(?:\s+(.*))?$"
)


@dataclass
class SshKey:
    key_type: str
    blob_b64: str
    comment: str = ""

    @property
    def openssh(self) -> str:
        return f"{self.key_type} {self.blob_b64}"

    @property
    def md5(self) -> str:
        d = hashlib.md5(base64.b64decode(self.blob_b64)).hexdigest()  # noqa: S324 - fingerprint only
        return ":".join(d[i:i + 2] for i in range(0, len(d), 2))

    @property
    def sha256(self) -> str:
        d = hashlib.sha256(base64.b64decode(self.blob_b64)).digest()
        return "SHA256:" + base64.b64encode(d).decode().rstrip("=")

    @property
    def sha1(self) -> str:
        d = hashlib.sha1(base64.b64decode(self.blob_b64)).hexdigest()  # noqa: S324 - fingerprint only
        return ":".join(d[i:i + 2] for i in range(0, len(d), 2))


def parse_ssh_key(text: str) -> SshKey | None:
    text = " ".join((text or "").split())
    m = SSH_KEY_RE.match(text)
    if not m:
        return None
    try:
        base64.b64decode(m.group(2), validate=True)
    except Exception:  # noqa: BLE001
        return None
    return SshKey(m.group(1), m.group(2), m.group(3) or "")


def parse_ssh2_key(text: str) -> SshKey | None:
    """RFC4716 / SSH2 public key format ('---- BEGIN SSH2 PUBLIC KEY ----'), as MOVEit exports."""
    if "BEGIN SSH2 PUBLIC KEY" not in text:
        return None
    body, in_body, cont = [], False, False
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("---- BEGIN"):
            in_body = True
            continue
        if line.startswith("---- END"):
            break
        if not in_body:
            continue
        if cont or re.match(r"^[A-Za-z-]+:", line):  # header lines (may continue with '\')
            cont = line.endswith("\\")
            continue
        body.append(line)
    blob = "".join(body)
    try:
        raw = base64.b64decode(blob, validate=True)
        ln = int.from_bytes(raw[:4], "big")
        key_type = raw[4:4 + ln].decode()
    except Exception:  # noqa: BLE001
        return None
    return parse_ssh_key(f"{key_type} {blob}")


def normalise_fingerprint(fp: str) -> str:
    fp = (fp or "").strip()
    if not fp:
        return ""
    if fp.upper().startswith("SHA256:"):
        return "SHA256:" + fp[7:].strip().rstrip("=")
    fp = re.sub(r"^(MD5|SHA1):", "", fp, flags=re.I)
    hexonly = re.sub(r"[^0-9a-fA-F]", "", fp).lower()
    if len(hexonly) in (32, 40):  # MD5 / SHA1
        return ":".join(hexonly[i:i + 2] for i in range(0, len(hexonly), 2))
    # Bare base64 SHA256 (no prefix)
    return "SHA256:" + fp.rstrip("=")


def load_key_dir(key_dir: Path | None) -> dict[str, SshKey]:
    """Index every public key in a folder by MD5, SHA1 and SHA256 fingerprint."""
    index: dict[str, SshKey] = {}
    if not key_dir:
        return index
    for p in sorted(key_dir.rglob("*")):
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        keys = []
        k2 = parse_ssh2_key(text)
        if k2:
            keys.append(k2)
        else:
            for line in text.splitlines():
                k = parse_ssh_key(line)
                if k:
                    keys.append(k)
        for k in keys:
            for fp in (k.md5, k.sha1, k.sha256):
                index[fp] = k
    log.info("Indexed %d public key fingerprint(s) from %s", len(index) // 3, key_dir)
    return index


# --------------------------------------------------------------------------- #
# Name mapping
# --------------------------------------------------------------------------- #

def to_container_name(text: str) -> str:
    """Make a valid container name: 3-63 chars, a-z 0-9 and single hyphens."""
    name = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    name = re.sub(r"-{2,}", "-", name)
    if len(name) < 3:
        name = (name + "-ctr").strip("-") if name else "root"
        name = name.ljust(3, "0")
    if len(name) > 63:
        h = hashlib.sha1(text.encode()).hexdigest()[:8]  # noqa: S324 - naming only
        name = name[:54].rstrip("-") + "-" + h
    return name


def to_local_username(text: str) -> str:
    """Azure SFTP local user names: lowercase letters and digits only, 3-64 chars."""
    name = re.sub(r"[^a-z0-9]", "", text.lower())
    if len(name) < 3:
        name = name.ljust(3, "0")
    if len(name) > 64:
        h = hashlib.sha1(text.encode()).hexdigest()[:8]  # noqa: S324 - naming only
        name = name[:56] + h
    return name


def split_moveit_path(folder: str) -> list[str]:
    parts = [p for p in re.split(r"[\\/]+", folder.strip()) if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ValueError(f"Folder path may not contain '..': {folder}")
    return parts


@dataclass
class FolderTarget:
    container: str
    directory: str  # '' = container root

    @property
    def home(self) -> str:
        return f"{self.container}/{self.directory}" if self.directory else self.container


def load_container_map(path: Path | None) -> dict[str, FolderTarget]:
    """Optional override CSV: MoveitFolder,Container[,Directory]."""
    out: dict[str, FolderTarget] = {}
    if not path:
        return out
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for rec in csv.DictReader(fh):
            norm = {_norm_header(k): (v or "").strip() for k, v in rec.items()}
            folder = norm.get("moveitfolder") or norm.get("folder")
            container = norm.get("container")
            if not folder or not container:
                continue
            if to_container_name(container) != container:
                raise SystemExit(f"Container map: '{container}' is not a valid container name")
            key = "/" + "/".join(split_moveit_path(folder)).lower()
            out[key] = FolderTarget(container, norm.get("directory", "").strip("/"))
    log.info("Loaded %d container mapping override(s)", len(out))
    return out


def resolve_folder(folder: str, strategy: str, strip_prefix: list[str],
                   overrides: dict[str, FolderTarget]) -> FolderTarget:
    parts = split_moveit_path(folder)
    # Longest-prefix match against explicit overrides
    for i in range(len(parts), 0, -1):
        k = "/" + "/".join(parts[:i]).lower()
        if k in overrides:
            base = overrides[k]
            rest = "/".join(parts[i:])
            d = "/".join(x for x in (base.directory, rest) if x)
            return FolderTarget(base.container, d)
    # Drop configured leading segments (e.g. 'Home' or 'Distribution')
    while parts and strip_prefix and parts[0].lower() in strip_prefix:
        parts = parts[1:]
    if not parts:
        raise ValueError(f"Folder '{folder}' is empty after stripping prefixes")
    if strategy == "top-level":
        return FolderTarget(to_container_name(parts[0]), "/".join(parts[1:]))
    # flatten: every distinct MOVEit folder becomes its own container
    return FolderTarget(to_container_name("-".join(parts)), "")


# --------------------------------------------------------------------------- #
# Plan
# --------------------------------------------------------------------------- #

@dataclass
class UserPlan:
    azure_name: str
    moveit_names: set[str] = field(default_factory=set)
    use_password: bool = False
    use_ssh_key: bool = False
    keys: dict[str, SshKey] = field(default_factory=dict)  # sha256 -> key
    scopes: dict[str, str] = field(default_factory=dict)  # container -> perms
    home: str = ""
    full_name: str = ""
    email: str = ""
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class Plan:
    containers: dict[str, set[str]] = field(default_factory=dict)  # container -> directories
    users: dict[str, UserPlan] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def build_plan(rows: list[ExtractRow], *, strategy: str, strip_prefix: list[str],
               overrides: dict[str, FolderTarget], key_index: dict[str, SshKey]) -> Plan:
    plan = Plan()
    # container -> MOVEit folders mapped into it (to detect over-granting / collisions)
    folder_seen: dict[str, set[str]] = {}

    for r in rows:
        az = to_local_username(r.username)
        up = plan.users.get(az)
        if up is None:
            up = plan.users[az] = UserPlan(azure_name=az)
        if up.moveit_names and r.username not in up.moveit_names:
            up.errors.append(
                f"Name collision: MOVEit users {sorted(up.moveit_names | {r.username})} all map to '{az}'")
        up.moveit_names.add(r.username)
        up.full_name = up.full_name or r.full_name
        up.email = up.email or r.email

        # Folder & permissions
        try:
            tgt = resolve_folder(r.folder, strategy, strip_prefix, overrides)
            perms = map_permissions(r.permissions)
        except ValueError as e:
            up.errors.append(f"line {r.line}: {e}")
            continue
        plan.containers.setdefault(tgt.container, set())
        if tgt.directory:
            plan.containers[tgt.container].add(tgt.directory)
        folder_seen.setdefault(tgt.container, set()).add(r.folder)
        if perms:
            merged = set(up.scopes.get(tgt.container, "")) | set(perms)
            up.scopes[tgt.container] = "".join(p for p in PERMISSION_ORDER if p in merged)
        else:
            up.notes.append(f"'{r.folder}' had no mappable permissions ({r.permissions!r}); skipped")
        if _truthy(r.home_folder) or not up.home:  # explicit home row wins, else first folder
            up.home = tgt.home

        # SSH keys
        key: SshKey | None = None
        if r.ssh_public_key:
            key = parse_ssh_key(r.ssh_public_key) or parse_ssh2_key(r.ssh_public_key)
            if not key:
                up.errors.append(f"line {r.line}: SSH public key is not a valid OpenSSH/SSH2 public key")
        if r.ssh_fingerprint:
            fp = normalise_fingerprint(r.ssh_fingerprint)
            if key:
                if fp not in (key.md5, key.sha1, key.sha256):
                    up.errors.append(
                        f"line {r.line}: fingerprint {r.ssh_fingerprint} does not match the supplied public key")
            else:
                key = key_index.get(fp)
                if not key:
                    up.errors.append(
                        f"line {r.line}: no public key found for fingerprint {r.ssh_fingerprint}. "
                        "Azure needs the full public key; export it from MOVEit (or ask the "
                        "client for it) and put it in --ssh-key-dir")
        if key:
            up.keys[key.sha256] = key

        # Auth method
        try:
            pw, use_key = parse_auth_method(r.auth_method, bool(r.ssh_public_key or r.ssh_fingerprint))
        except ValueError as e:
            up.errors.append(f"line {r.line}: {e}")
            continue
        up.use_password |= pw
        up.use_ssh_key |= use_key

    # Post checks
    for up in plan.users.values():
        if up.use_ssh_key and not up.keys and not any("fingerprint" in e or "public key" in e for e in up.errors):
            up.errors.append("SSH key authentication requested but no public key or fingerprint supplied")
        if not up.use_password and not up.use_ssh_key:
            up.use_password = True
        if up.use_password and up.use_ssh_key:
            up.notes.append("Password AND key configured: Azure SFTP accepts EITHER one (not both together)")
        if not up.scopes:
            up.errors.append("User has no folder permissions")
        if len(up.scopes) > 100:
            up.errors.append(f"User has {len(up.scopes)} container scopes; Azure allows max 100 per local user")
        if up.home and up.home.split("/")[0] not in up.scopes:
            up.notes.append(f"Home directory '{up.home}' is not in a container the user has permissions on")

    if strategy == "top-level":
        for ctr, folders in folder_seen.items():
            if len(folders) > 1:
                plan.warnings.append(
                    f"Container '{ctr}' holds {len(folders)} MOVEit folders; permissions are granted at "
                    f"container level, so users get access to ALL of: {sorted(folders)}")

    # Container name collisions from different source folders in flatten mode
    if strategy == "flatten":
        for ctr, folders in folder_seen.items():
            if len({f.strip('/\\').lower() for f in folders}) > 1:
                plan.warnings.append(f"Different MOVEit folders map to the same container '{ctr}': {sorted(folders)}")
    return plan


def print_plan(plan: Plan) -> None:
    print("\n=== CONTAINERS ===")
    for c in sorted(plan.containers):
        dirs = sorted(plan.containers[c])
        print(f"  {c}" + (f"  (+{len(dirs)} dir(s): {', '.join(dirs)})" if dirs else ""))
    print("\n=== USERS ===")
    for u in sorted(plan.users.values(), key=lambda x: x.azure_name):
        auth = "+".join(a for a, on in (("password", u.use_password), ("sshkey", u.use_ssh_key)) if on)
        scopes = ", ".join(f"{c}:{p}" for c, p in sorted(u.scopes.items()))
        print(f"  {u.azure_name:<24} from {sorted(u.moveit_names)} auth={auth} keys={len(u.keys)} "
              f"home={u.home} scopes=[{scopes}]")
        for n in u.notes:
            print(f"      note : {n}")
        for e in u.errors:
            print(f"      ERROR: {e}")
    if plan.warnings:
        print("\n=== WARNINGS ===")
        for w in plan.warnings:
            print(f"  ! {w}")
    print()


# --------------------------------------------------------------------------- #
# Azure
# --------------------------------------------------------------------------- #

@dataclass
class UserResult:
    plan: UserPlan
    status: str = "pending"
    password: str = ""
    notes: list[str] = field(default_factory=list)


class AzureSftpTarget:
    def __init__(self, subscription_id: str, resource_group: str, account: str, credential,
                 mgmt_client=None, dfs_client=None):
        from azure.mgmt.storage import StorageManagementClient
        self.rg, self.account, self.credential = resource_group, account, credential
        self.mgmt = mgmt_client or StorageManagementClient(credential, subscription_id)
        self._dfs = dfs_client

    @property
    def dfs(self):
        if self._dfs is None:
            from azure.storage.filedatalake import DataLakeServiceClient
            self._dfs = DataLakeServiceClient(f"https://{self.account}.dfs.core.windows.net",
                                              credential=self.credential)
        return self._dfs

    def preflight(self) -> None:
        acct = self.mgmt.storage_accounts.get_properties(self.rg, self.account)
        problems = []
        if not getattr(acct, "is_hns_enabled", False):
            problems.append("hierarchical namespace is not enabled")
        if not getattr(acct, "is_sftp_enabled", False):
            problems.append("SFTP is not enabled")
        if getattr(acct, "is_local_user_enabled", None) is False:
            problems.append("local users are disabled")
        if problems:
            raise SystemExit(f"Storage account '{self.account}': " + "; ".join(problems))
        log.info("Storage account %s: SFTP + HNS enabled", self.account)

    def ensure_container(self, name: str) -> str:
        from azure.core.exceptions import ResourceNotFoundError
        from azure.mgmt.storage.models import BlobContainer
        try:
            self.mgmt.blob_containers.get(self.rg, self.account, name)
            return "exists"
        except ResourceNotFoundError:
            self.mgmt.blob_containers.create(self.rg, self.account, name, BlobContainer())
            return "created"

    def ensure_directory(self, container: str, path: str) -> str:
        d = self.dfs.get_file_system_client(container).get_directory_client(path)
        if d.exists():
            return "exists"
        d.create_directory()
        return "created"

    def get_user(self, name: str):
        from azure.core.exceptions import ResourceNotFoundError
        try:
            return self.mgmt.local_users.get(self.rg, self.account, name)
        except ResourceNotFoundError:
            return None

    def upsert_user(self, up: UserPlan, keep_existing_password: bool):
        from azure.mgmt.storage.models import LocalUser, PermissionScope, SshPublicKey
        user = LocalUser(
            permission_scopes=[PermissionScope(permissions=p, service="blob", resource_name=c)
                               for c, p in sorted(up.scopes.items())],
            home_directory=up.home or None,
            ssh_authorized_keys=[SshPublicKey(description=(k.comment or f"migrated-{i + 1}")[:64], key=k.openssh)
                                 for i, k in enumerate(up.keys.values())] if up.use_ssh_key else [],
            has_ssh_key=bool(up.use_ssh_key and up.keys),
            has_ssh_password=bool(up.use_password and keep_existing_password),
            has_shared_key=False,
        )
        return self.mgmt.local_users.create_or_update(self.rg, self.account, up.azure_name, user)

    def regenerate_password(self, name: str) -> str:
        return self.mgmt.local_users.regenerate_password(self.rg, self.account, name).ssh_password


def apply_plan(plan: Plan, target: AzureSftpTarget, *, create_dirs: bool, rotate_passwords: bool,
               continue_on_error: bool) -> list[UserResult]:
    # Containers & directories
    for c in sorted(plan.containers):
        log.info("Container %-40s %s", c, target.ensure_container(c))
        if create_dirs:
            # create parents first
            all_dirs = set()
            for d in plan.containers[c]:
                parts = PurePosixPath(d).parts
                all_dirs.update("/".join(parts[:i]) for i in range(1, len(parts) + 1))
            for d in sorted(all_dirs, key=lambda x: (x.count("/"), x)):
                try:
                    log.info("  dir %-44s %s", d, target.ensure_directory(c, d))
                except Exception as e:  # noqa: BLE001
                    msg = (f"Could not create directory {c}/{d}: {e}. The identity needs the "
                           "'Storage Blob Data Contributor' role (or rerun with --skip-directories).")
                    if not continue_on_error:
                        raise SystemExit(msg) from e
                    log.error(msg)

    results = []
    for up in sorted(plan.users.values(), key=lambda x: x.azure_name):
        res = UserResult(plan=up)
        results.append(res)
        if up.errors:
            res.status = "SKIPPED (validation errors)"
            res.notes.extend(up.errors)
            continue
        try:
            existing = target.get_user(up.azure_name)
            existing_pw = bool(existing and getattr(existing, "has_ssh_password", False))
            new_pw_needed = up.use_password and (not existing_pw or rotate_passwords)
            # Create/update first (keeping any existing password), then generate one if needed.
            target.upsert_user(up, keep_existing_password=up.use_password and existing_pw)
            if new_pw_needed:
                res.password = target.regenerate_password(up.azure_name)
            elif up.use_password:
                res.password = ""
                res.notes.append("Existing password retained (use --rotate-passwords to issue a new one)")
            res.status = "updated" if existing else "created"
            log.info("User %-24s %s", up.azure_name, res.status)
        except Exception as e:  # noqa: BLE001
            res.status = f"FAILED: {e}"
            log.error("User %s failed: %s", up.azure_name, e)
            if not continue_on_error:
                raise
    return results


def store_in_key_vault(results: list[UserResult], vault_url: str, account: str, credential) -> None:
    from azure.keyvault.secrets import SecretClient
    client = SecretClient(vault_url=vault_url, credential=credential)
    for r in results:
        if r.password:
            name = to_container_name(f"sftp-{account}-{r.plan.azure_name}")[:127]
            client.set_secret(name, r.password, content_type="sftp-password",
                              tags={"storageAccount": account, "sftpUser": r.plan.azure_name})
            r.notes.append(f"Password stored in Key Vault secret '{name}'")


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #

OUTPUT_FIELDS = [
    "MoveitUsername", "AzureUsername", "FullName", "Email", "SftpHost", "SftpPort", "SftpLoginName",
    "AuthMethod", "Password", "SshKeyFingerprintsSHA256", "SshKeyFingerprintsMD5",
    "HomeDirectory", "ContainerPermissions", "Status", "Notes",
]


def write_output(results: list[UserResult], path: Path, account: str, redact: bool) -> None:
    host = f"{account}.blob.core.windows.net"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=OUTPUT_FIELDS)
        w.writeheader()
        for r in results:
            up = r.plan
            auth = " + ".join(a for a, on in (("Password", up.use_password), ("SSH key", up.use_ssh_key)) if on)
            w.writerow({
                "MoveitUsername": ";".join(sorted(up.moveit_names)),
                "AzureUsername": up.azure_name,
                "FullName": up.full_name,
                "Email": up.email,
                "SftpHost": host,
                "SftpPort": 22,
                "SftpLoginName": f"{account}.{up.azure_name}",
                "AuthMethod": auth,
                "Password": ("<in Key Vault>" if redact and r.password else r.password),
                "SshKeyFingerprintsSHA256": ";".join(k.sha256 for k in up.keys.values()),
                "SshKeyFingerprintsMD5": ";".join(k.md5 for k in up.keys.values()),
                "HomeDirectory": up.home,
                "ContainerPermissions": ";".join(f"{c}:{p}" for c, p in sorted(up.scopes.items())),
                "Status": r.status,
                "Notes": " | ".join(up.notes + r.notes),
            })
    log.info("Wrote %d user record(s) to %s (file mode 600 - it contains credentials)", len(results), path)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--extract", required=True, type=Path, help="MOVEit extract CSV")
    ap.add_argument("--subscription-id", default=os.environ.get("AZURE_SUBSCRIPTION_ID"))
    ap.add_argument("--resource-group", help="Resource group of the storage account")
    ap.add_argument("--storage-account", required=True)
    ap.add_argument("--output", type=Path, default=Path("sftp_users_output.csv"))
    ap.add_argument("--ssh-key-dir", type=Path,
                    help="Folder of exported public keys (OpenSSH or SSH2 format) used to resolve thumbprints")
    ap.add_argument("--container-strategy", choices=["flatten", "top-level"], default="flatten",
                    help="flatten (default): each MOVEit folder -> its own container (keeps per-folder "
                         "isolation). top-level: first path segment -> container, the rest -> directories")
    ap.add_argument("--strip-prefix", default="",
                    help="Comma-separated leading folder names to drop, e.g. 'Home,Distribution'")
    ap.add_argument("--container-map", type=Path,
                    help="Optional CSV (MoveitFolder,Container,Directory) overriding the folder->container mapping")
    ap.add_argument("--skip-directories", action="store_true",
                    help="Do not create sub-directories (avoids needing a data-plane RBAC role)")
    ap.add_argument("--rotate-passwords", action="store_true",
                    help="Issue new passwords to users that already exist and already have one")
    ap.add_argument("--key-vault-url", help="Also store generated passwords in this Key Vault")
    ap.add_argument("--redact-output", action="store_true",
                    help="With --key-vault-url: don't write passwords into the output CSV")
    ap.add_argument("--continue-on-error", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="Validate and show the plan; make no changes")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s")
    for noisy in ("azure", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    if a.redact_output and not a.key_vault_url:
        ap.error("--redact-output requires --key-vault-url")

    rows = load_extract(a.extract)
    plan = build_plan(
        rows,
        strategy=a.container_strategy,
        strip_prefix=[s.strip().lower() for s in a.strip_prefix.split(",") if s.strip()],
        overrides=load_container_map(a.container_map),
        key_index=load_key_dir(a.ssh_key_dir),
    )
    print_plan(plan)
    bad = [u for u in plan.users.values() if u.errors]
    if bad:
        log.warning("%d of %d user(s) have validation errors and will be skipped", len(bad), len(plan.users))

    if a.dry_run:
        log.info("Dry run - no changes made")
        return 1 if bad else 0

    if not (a.subscription_id and a.resource_group):
        ap.error("--subscription-id (or AZURE_SUBSCRIPTION_ID) and --resource-group are required unless --dry-run")

    from azure.identity import DefaultAzureCredential
    cred = DefaultAzureCredential()
    target = AzureSftpTarget(a.subscription_id, a.resource_group, a.storage_account, cred)
    target.preflight()
    results = apply_plan(plan, target, create_dirs=not a.skip_directories,
                         rotate_passwords=a.rotate_passwords, continue_on_error=a.continue_on_error)
    if a.key_vault_url:
        store_in_key_vault(results, a.key_vault_url, a.storage_account, cred)
    write_output(results, a.output, a.storage_account, redact=a.redact_output)

    failed = [r for r in results if not r.status.startswith(("created", "updated"))]
    log.info("Done: %d ok, %d skipped/failed", len(results) - len(failed), len(failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
