# MOVEit Transfer → Azure Storage SFTP migration

`migrate_moveit_sftp.py` reads an extract of MOVEit users, folders, folder permissions and
authentication methods, then sets up an **existing** storage account that already has SFTP
enabled:

1. Creates a blob container for each MOVEit folder (and optionally the sub-directories).
2. Creates or updates an SFTP **local user** per MOVEit user, with:
   - container permissions mapped from the MOVEit folder permissions
   - SSH public keys (given in the extract, or looked up from a thumbprint)
   - an Azure-generated password where the user logs in with a password
3. Writes a CSV with every user's login name, host, password and key fingerprints.
   It can also save the passwords to Key Vault.

## Things to know before you start

| Topic | What it means for you |
|---|---|
| **You can't choose the passwords** | Azure generates SFTP passwords itself, and MOVEit stores them hashed, so existing passwords can't be carried over. Every password user gets a new password, which is in the output file, and you'll need to send it to them. |
| **A thumbprint alone isn't enough** | Azure needs the full public key (`ssh-rsa AAAA…`). A fingerprint can't be turned back into a key. Export the users' public keys from MOVEit (or ask the clients for them) into a folder, and pass it with `--ssh-key-dir`. The script matches each thumbprint in the extract to a key in that folder. It accepts MD5 (`aa:bb:…`), SHA1 and `SHA256:…` fingerprints, and keys in OpenSSH or SSH2 (RFC4716) format. |
| **Permissions apply to a whole container** | Azure SFTP grants access per container, not per sub-folder. By default (`--container-strategy flatten`) each MOVEit folder gets its own container, so users keep the same separation they had. `top-level` maps `/Partners/Acme/In` to container `partners`, directory `Acme/In`, but then anyone with access to `partners` sees every partner. The script warns when this happens. |
| **"Password + key" users** | Azure lets these users log in with either one. It can't require both at once like MOVEit can. |
| **Names are changed** | Local user names may only contain lowercase letters and digits (`acme.batch` → `acmebatch`). Container names may only contain lowercase letters, digits and hyphens, 3–63 characters. The plan shows every name change, and the script refuses to merge two users whose names come out the same. |
| **Login format** | `sftp <account>.<user>@<account>.blob.core.windows.net`. Each user's home directory is set, so they land in their home folder. |

## Extract format (CSV)

One row per **user + folder**. The header names aren't case-sensitive, and common alternatives
are accepted (e.g. `Thumbprint` for `SSHFingerprint`). See `sample/moveit_extract.csv` for an example.

| Column | Required | Example | Notes |
|---|---|---|---|
| Username | yes | `acme.batch` | |
| Folder | yes | `/Partners/Acme/Inbound` | `/` or `\` both work |
| Permissions | yes | `Read;Write;Delete;List` | Also accepts `Upload`, `Download`, `Admin`, or Azure letters like `rwdl`. `Notify`/`Subfolders` are ignored. |
| AuthMethod | no | `Password`, `SSH Key`, `Both` | If blank: key if one is given, otherwise password |
| SSHPublicKey | no | `ssh-ed25519 AAAA… comment` | The full public key |
| SSHFingerprint | no | `97:d7:…` or `SHA256:…` | Looked up in `--ssh-key-dir` |
| HomeFolder | no | `Y` | Marks the user's home folder. If none is marked, the first folder is used. |
| FullName, Email | no | | Copied into the output |

How permissions map: Read/Download → `r`, Write/Upload → `w`+`c`, Delete → `d`, List → `l`, Admin → `rwdlc`.
If a user has several folders that end up in the same container, their permissions are combined.

## Prerequisites

- Python 3.9+ and `pip install -r requirements.txt`
- Signed in through `DefaultAzureCredential` (`az login`, a managed identity, or a service principal in environment variables) with:
  - **Storage Account Contributor** (or Contributor) on the storage account, to create containers and local users and to generate passwords
  - **Storage Blob Data Contributor**, only needed to create sub-directories (`--skip-directories` avoids it)
  - **Key Vault Secrets Officer** on the vault, if you use `--key-vault-url`

## Usage

```bash
# 1. Validate the extract and review the plan (does not connect to Azure)
python migrate_moveit_sftp.py --extract moveit_extract.csv --storage-account mysftpacct \
    --ssh-key-dir ./exported_keys --strip-prefix Home --dry-run

# 2. Apply
python migrate_moveit_sftp.py --extract moveit_extract.csv \
    --subscription-id <sub-id> --resource-group rg-sftp --storage-account mysftpacct \
    --ssh-key-dir ./exported_keys --strip-prefix Home \
    --output ./sftp_users_output.csv \
    --key-vault-url https://kv-sftp.vault.azure.net   # optional
```

Useful options:

- `--strip-prefix Home,Distribution`: drops these leading folder names, so `/Home/jsmith` becomes container `jsmith`.
- `--container-map map.csv`: sets container names yourself (`MoveitFolder,Container,Directory`). The longest matching prefix wins, and any remaining path becomes a directory. See `sample/container_map.csv`.
- `--rotate-passwords`: by default, rerunning keeps existing users' passwords, and they show as blank with a note in the output. Use this flag to issue new ones.
- `--redact-output` (with `--key-vault-url`): leaves passwords out of the CSV.
- `--continue-on-error`: carries on past a failing user instead of stopping.

Users with validation errors (for example a thumbprint with no matching key) are **skipped**.
They are listed in the output with the reason, and you can fix the extract and rerun. Reruns are
safe: existing containers are left alone, and users are updated to match the extract. Note that
each user's SSH keys and permissions are **replaced** with what the extract says.

## Output

`sftp_users_output.csv` is written with permissions `600`. It **contains passwords**, so store it
securely and delete it once the credentials have been handed over. Columns: `MoveitUsername,
AzureUsername, FullName, Email, SftpHost, SftpPort, SftpLoginName, AuthMethod, Password,
SshKeyFingerprintsSHA256, SshKeyFingerprintsMD5, HomeDirectory, ContainerPermissions, Status, Notes`.

## Tests

```bash
pip install pytest && python -m pytest -q tests
```
The tests run against a fake Azure backend, so they need no subscription.
