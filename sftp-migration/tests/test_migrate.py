import csv
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from azure.core.exceptions import ResourceNotFoundError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import migrate_moveit_sftp as m  # noqa: E402

SAMPLE = ROOT / "sample"


# ---------------------------------------------------------------- unit tests

@pytest.mark.parametrize("raw,expected", [
    ("Read;Write;Delete;List", "rwdlc"),
    ("Read, List", "rl"),
    ("Upload|Download", "rwc"),
    ("Admin", "rwdlc"),
    ("rwl", "rwl"),
    ("Read;Notify;Subfolders", "r"),
    ("", ""),
])
def test_map_permissions(raw, expected):
    assert m.map_permissions(raw) == expected


def test_map_permissions_unknown():
    with pytest.raises(ValueError):
        m.map_permissions("Read;Teleport")


@pytest.mark.parametrize("raw,has_key,expected", [
    ("Password", False, (True, False)),
    ("SSH Key", True, (False, True)),
    ("Both", True, (True, True)),
    ("Password or Key", True, (True, True)),
    ("", True, (False, True)),
    ("", False, (True, False)),
])
def test_parse_auth_method(raw, has_key, expected):
    assert m.parse_auth_method(raw, has_key) == expected


@pytest.mark.parametrize("raw,expected", [
    ("Partners/Acme Corp/In_bound", "partners-acme-corp-in-bound"),
    ("AB", "ab-ctr"),
    ("x" * 80, None),
])
def test_container_name(raw, expected):
    name = m.to_container_name(raw)
    assert 3 <= len(name) <= 63
    assert name == name.lower() and "--" not in name and not name.startswith("-")
    if expected:
        assert name == expected


def test_local_username():
    assert m.to_local_username("Acme.Batch_01") == "acmebatch01"
    assert len(m.to_local_username("a")) == 3


def test_fingerprint_normalisation():
    assert m.normalise_fingerprint("MD5:AA:BB:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99") == \
        "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99"
    assert m.normalise_fingerprint("aabbccddeeff00112233445566778899") == \
        "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99"
    assert m.normalise_fingerprint("SHA256:abc=") == "SHA256:abc"


def test_key_dir_resolves_openssh_and_ssh2():
    idx = m.load_key_dir(SAMPLE / "keys")
    types = {k.key_type for k in idx.values()}
    assert types == {"ssh-rsa", "ssh-ed25519"}


def test_resolve_folder_strategies():
    assert m.resolve_folder("/Partners/Acme/In", "flatten", [], {}).home == "partners-acme-in"
    t = m.resolve_folder("\\Partners\\Acme\\In", "top-level", [], {})
    assert (t.container, t.directory) == ("partners", "Acme/In")
    assert m.resolve_folder("/Home/jsmith", "flatten", ["home"], {}).container == "jsmith"
    ov = {"/partners/acme": m.FolderTarget("acme", "data")}
    t = m.resolve_folder("/Partners/Acme/In", "flatten", [], ov)
    assert (t.container, t.directory) == ("acme", "data/In")
    with pytest.raises(ValueError):
        m.resolve_folder("/a/../b", "flatten", [], {})


def _plan(strategy="flatten"):
    rows = m.load_extract(SAMPLE / "moveit_extract.csv")
    return m.build_plan(rows, strategy=strategy, strip_prefix=["home"], overrides={},
                        key_index=m.load_key_dir(SAMPLE / "keys"))


def test_build_plan_from_sample():
    plan = _plan()
    assert not any(u.errors for u in plan.users.values())
    js = plan.users["jsmith"]
    assert js.use_password and not js.use_ssh_key
    assert js.scopes == {"jsmith": "rwdlc", "distribution-finance-outbound": "rl"}
    assert js.home == "jsmith"
    acme = plan.users["acmebatch"]
    assert acme.use_ssh_key and len(acme.keys) == 1 and not acme.use_password
    assert plan.users["globexsftp"].use_password and plan.users["globexsftp"].use_ssh_key


def test_missing_key_for_thumbprint_is_an_error(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text("Username,Folder,Permissions,AuthMethod,Thumbprint\n"
                 "bob,/in,Read,SSH Key,aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99\n")
    plan = m.build_plan(m.load_extract(p), strategy="flatten", strip_prefix=[], overrides={}, key_index={})
    assert any("no public key found" in e for e in plan.users["bob"].errors)


def test_top_level_warns_about_shared_container():
    plan = _plan("top-level")
    assert any("partners" in w for w in plan.warnings)


# ------------------------------------------------------- fake Azure end-to-end

class FakeMgmt:
    def __init__(self, existing_users=None):
        self.containers, self.users, self.pw_calls = set(), dict(existing_users or {}), []
        outer = self

        class BC:
            def get(self, rg, acct, name):
                if name not in outer.containers:
                    raise ResourceNotFoundError("nope")

            def create(self, rg, acct, name, body):
                outer.containers.add(name)

        class LU:
            def get(self, rg, acct, name):
                if name not in outer.users:
                    raise ResourceNotFoundError("nope")
                return outer.users[name]

            def create_or_update(self, rg, acct, name, user):
                outer.users[name] = user
                return user

            def regenerate_password(self, rg, acct, name):
                outer.pw_calls.append(name)
                outer.users[name].has_ssh_password = True
                return SimpleNamespace(ssh_password=f"pw-{name}")

        class SA:
            def get_properties(self, rg, acct):
                return SimpleNamespace(is_hns_enabled=True, is_sftp_enabled=True, is_local_user_enabled=True)

        self.blob_containers, self.local_users, self.storage_accounts = BC(), LU(), SA()


class FakeDfs:
    def __init__(self):
        self.dirs = set()

    def get_file_system_client(self, c):
        outer = self

        class FS:
            def get_directory_client(self, p):
                return SimpleNamespace(exists=lambda: (c, p) in outer.dirs,
                                       create_directory=lambda: outer.dirs.add((c, p)))
        return FS()


def _target(mgmt, dfs=None):
    return m.AzureSftpTarget("sub", "rg", "acct", credential=None, mgmt_client=mgmt, dfs_client=dfs or FakeDfs())


def test_apply_creates_everything_and_writes_output(tmp_path):
    plan = _plan("top-level")
    mgmt, dfs = FakeMgmt(), FakeDfs()
    t = _target(mgmt, dfs)
    t.preflight()
    results = m.apply_plan(plan, t, create_dirs=True, rotate_passwords=False, continue_on_error=False)

    assert mgmt.containers == {"distribution", "jsmith", "partners"}
    assert ("partners", "Acme") in dfs.dirs and ("partners", "Acme/Inbound") in dfs.dirs
    assert set(mgmt.pw_calls) == {"jsmith", "auditor", "globexsftp"}
    acme = mgmt.users["acmebatch"]
    assert acme.has_ssh_key and not acme.has_ssh_password and not acme.has_shared_key
    assert acme.ssh_authorized_keys[0].key.startswith("ssh-ed25519 ")
    assert acme.home_directory == "partners/Acme/Inbound"
    assert {(s.resource_name, s.permissions) for s in mgmt.users["jsmith"].permission_scopes} == \
        {("jsmith", "rwdlc"), ("distribution", "rl")}

    out = tmp_path / "out.csv"
    m.write_output(results, out, "acct", redact=False)
    rows = {r["AzureUsername"]: r for r in csv.DictReader(out.open())}
    assert rows["jsmith"]["Password"] == "pw-jsmith"
    assert rows["jsmith"]["SftpLoginName"] == "acct.jsmith"
    assert rows["acmebatch"]["Password"] == "" and rows["acmebatch"]["SshKeyFingerprintsSHA256"].startswith("SHA256:")
    assert oct(out.stat().st_mode & 0o777) == "0o600"


def test_rerun_keeps_existing_password_unless_rotated():
    existing = {"jsmith": SimpleNamespace(has_ssh_password=True)}
    mgmt = FakeMgmt(existing)
    res = m.apply_plan(_plan(), _target(mgmt), create_dirs=False, rotate_passwords=False, continue_on_error=False)
    js = next(r for r in res if r.plan.azure_name == "jsmith")
    assert js.status == "updated" and js.password == "" and "jsmith" not in mgmt.pw_calls
    assert mgmt.users["jsmith"].has_ssh_password is True

    mgmt = FakeMgmt({"jsmith": SimpleNamespace(has_ssh_password=True)})
    res = m.apply_plan(_plan(), _target(mgmt), create_dirs=False, rotate_passwords=True, continue_on_error=False)
    assert next(r for r in res if r.plan.azure_name == "jsmith").password == "pw-jsmith"


def test_cli_dry_run():
    assert m.main(["--extract", str(SAMPLE / "moveit_extract.csv"), "--storage-account", "acct",
                   "--ssh-key-dir", str(SAMPLE / "keys"), "--dry-run"]) == 0
