"""Approvals: how a human says "this flagged change is intended".

Every guard check (behaviour diff, test tampering, new capabilities, protected files) fails until
the change is fixed or approved. Approvals live in ``.pinbehave/accepted.json`` so they show up
in code review:

    {"base": "<commit sha>",
     "accepted": {"behavior:app.pricing.total": {"kind": "behavior", "name": "app.pricing.total",
                  "reason": "...", "digest": "...", "signer": "you@example.com",
                  "signature": "-----BEGIN SSH SIGNATURE-----..."}}}

An approval covers one kind of finding (behavior, test, capability or file): an approval of one
kind never silences a finding of another. Approvals only count for the base commit they were made
against, and each one records a digest of the whole file it approved (both candidate files for a
module, e.g. ``foo.py`` and ``src/foo.py``). If the file changes afterwards, including helpers,
constants, fixtures or markers the finding may depend on, the approval goes stale and the finding
comes back. Changes in *other* files the code imports don't stale it.

Signed approvals
----------------
Anyone who can write files, including a coding agent, can write ``accepted.json``. To stop an
agent approving its own changes, add trusted SSH public keys to ``.pinbehave/allowed_signers``
(``pinbehave signers add``). Once that file is in the *base* commit:

* every approval must carry an SSH signature (``ssh-keygen -Y sign``) by a listed key;
* the signers list is read from the base commit, never the working tree, so a change can't
  add its own key and approve itself;
* approving needs an interactive terminal, and the signing key should have a passphrase or be a
  hardware key, since an agent running as you can otherwise use it.

Once ``allowed_signers`` is committed, signatures are required even if it lists no keys. The one
exception is bootstrapping: while the committed list has no keys, an unsigned approval may change
the list itself (to add the first key), and the guard warns about it. Without it, approvals are trusted as written: fine for solo use, and
the guard says so in its output when it relies on one.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .behavior import GitError, _git
from .report import WARN, Finding

ACCEPT_FILE = ".pinbehave/accepted.json"
SIGNERS_FILE = ".pinbehave/allowed_signers"
NAMESPACE = "pinbehave-approval"
KINDS = ("behavior", "test", "capability", "file", "spec")
HUMAN_ONLY = ("test", "capability", "file", "spec")  # never approvable from a non-interactive session


class ApprovalError(RuntimeError):
    pass


@dataclass
class Approvals:
    trusted: dict[tuple[str, str], str] = field(default_factory=dict)  # (kind, name) -> reason
    problems: list[Finding] = field(default_factory=list)
    signing_required: bool = False

    def get(self, kind: str, *names: str) -> str | None:
        for n in names:
            if (kind, n) in self.trusted:
                return self.trusted[(kind, n)]
        return None

    def of_kind(self, kind: str) -> dict[str, str]:
        return {n: r for (k, n), r in self.trusted.items() if k == kind}


def _key(kind: str, name: str) -> str:
    return f"{kind}:{name}"


# ------------------------------------------------------------------ what an approval is bound to

def infer_kind(name: str) -> str:
    if name.count(":") == 2 and "::" not in name:
        return "capability"
    if "::" in name or name.endswith(".py"):
        return "test"
    return "behavior"


def _module_files(root: Path, module: str) -> list[Path]:
    """Every file the module name could refer to (root and src/ layouts)."""
    rel = module.replace(".", "/")
    return [root / c for prefix in ("", "src/") for c in (f"{prefix}{rel}.py", f"{prefix}{rel}/__init__.py")
            if (root / c).is_file()]


def _sha(text: str | bytes) -> str:
    return hashlib.sha256(text.encode() if isinstance(text, str) else text).hexdigest()


def _files_digest(paths: list[Path], root: Path) -> str:
    if not paths:
        return "missing"
    h = hashlib.sha256()
    for p in sorted(paths):
        h.update(p.relative_to(root).as_posix().encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()


def digest(root: Path, kind: str, name: str) -> str:
    """Fingerprint of the file(s) an approval covers.

    Whole files, not single functions: a finding can depend on module constants, helpers,
    fixtures and markers outside the named function, so any edit to the file stales it.
    """
    try:
        if kind in ("file", "test"):
            p = root / name.partition("::")[0]
            return _sha(p.read_bytes()) if p.is_file() else "deleted"
        module = name.split(":")[0] if kind == "capability" else name.rpartition(".")[0]
        return _files_digest(_module_files(root, module), root)
    except (OSError, ValueError):
        return "unreadable"


# ------------------------------------------------------------------ signatures

def _payload(base: str, name: str, entry: dict[str, Any]) -> bytes:
    fields = {"base": base, "name": name, **{k: entry.get(k) for k in ("kind", "reason", "digest", "signer")}}
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()


def _ssh_keygen() -> str:
    exe = shutil.which("ssh-keygen")
    if not exe:
        raise ApprovalError("ssh-keygen not found; install OpenSSH 8.2 or later to sign or verify approvals")
    return exe


def sign(payload: bytes, key: str) -> str:
    exe = _ssh_keygen()
    with tempfile.TemporaryDirectory() as t:
        msg = Path(t) / "approval"
        msg.write_bytes(payload)
        # argument list, no shell, so nothing is interpreted. No capture of stdin/stderr: ssh-keygen
        # may ask for the key's passphrase
        try:
            r = subprocess.run([exe, "-Y", "sign", "-q", "-f", os.path.expanduser(key), "-n", NAMESPACE, str(msg)],
                               stdout=subprocess.DEVNULL, timeout=300, check=False)
        except subprocess.TimeoutExpired as e:
            raise ApprovalError("signing timed out after 300s") from e
        sig = msg.with_suffix(".sig")
        if r.returncode != 0 or not sig.exists():
            raise ApprovalError(f"signing with {key} failed")
        return sig.read_text()


def verify(payload: bytes, signature: str, signer: str, allowed_signers: str) -> bool:
    exe = _ssh_keygen()
    with tempfile.TemporaryDirectory() as t:
        signers, sig = Path(t) / "allowed_signers", Path(t) / "approval.sig"
        signers.write_text(allowed_signers)
        sig.write_text(signature)
        try:
            r = subprocess.run([exe, "-Y", "verify", "-f", str(signers), "-I", signer, "-n", NAMESPACE, "-s", str(sig)],
                               input=payload, capture_output=True, timeout=60, check=False)
        except subprocess.TimeoutExpired as e:
            raise ApprovalError("signature check timed out after 60s") from e
        return r.returncode == 0


def base_signers(root: Path, base_sha: str) -> str | None:
    """allowed_signers as of the base commit (the working-tree copy is never trusted).

    None only when the file isn't committed. A committed file with no keys still requires
    signatures, so nothing can be approved until a key is added through review.
    """
    try:
        return _git(root, "show", f"{base_sha}:{SIGNERS_FILE}")
    except GitError:
        return None


def has_keys(signers: str | None) -> bool:
    return bool(signers) and any(line.strip() and not line.lstrip().startswith("#")
                                 for line in (signers or "").splitlines())


def _git_config(root: Path, key: str) -> str | None:
    try:
        return _git(root, "config", "--get", key).strip() or None
    except GitError:
        return None


def signing_key(root: Path, explicit: str | None = None) -> str | None:
    if explicit:
        return explicit
    if os.environ.get("PINBEHAVE_SIGNING_KEY"):
        return os.environ["PINBEHAVE_SIGNING_KEY"]
    if _git_config(root, "gpg.format") == "ssh":
        key = _git_config(root, "user.signingkey")
        if key and not key.startswith("key::"):
            return key
    return None


# ------------------------------------------------------------------ read / write

def _read(root: Path, base_sha: str) -> dict[str, Any]:
    """Raw entries for base_sha. Malformed files are treated as empty, never a crash."""
    path = root / ACCEPT_FILE
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except (ValueError, UnicodeDecodeError, OSError, RecursionError):  # JSONDecodeError is a ValueError
        return {}
    if not isinstance(data, dict) or data.get("base") != base_sha or not isinstance(data.get("accepted"), dict):
        return {}
    return data["accepted"]


def load(root: Path, base_sha: str) -> Approvals:
    signers = base_signers(root, base_sha)
    out = Approvals(signing_required=signers is not None)
    for key, entry in _read(root, base_sha).items():
        def problem(msg: str, name: str = str(key)) -> None:
            out.problems.append(Finding(WARN, name, "approval", msg,
                                        hint="the approval is ignored, so the original finding stands"))
        if not isinstance(entry, dict):
            problem("old-format or malformed approval (no kind or fingerprint); approve it again")
            continue
        kind, name = entry.get("kind"), entry.get("name")
        if kind not in KINDS or not isinstance(name, str) or key != _key(kind, name):
            problem("malformed approval (kind and name don't match its key); approve it again")
            continue
        if not entry.get("digest") or digest(root, kind, name) != entry["digest"]:
            problem("the file changed after this approval was given; approve it again if the new version is right",
                    name)
            continue
        if signers is not None and not has_keys(signers) and kind == "file" and name == SIGNERS_FILE:
            # bootstrap: the signer list is committed but empty, so nothing could sign the first key.
            # An unsigned approval may add keys to it (it is still reviewed, and protected by CODEOWNERS).
            out.trusted[(kind, name)] = str(entry.get("reason", ""))
            out.problems.append(Finding(WARN, name, "approval", "unsigned approval accepted for adding the first "
                                                                "signing key; review this change carefully"))
            continue
        if signers is not None:
            if not entry.get("signature") or not entry.get("signer"):
                problem("approval is unsigned, and this repository requires signed approvals", name)
                continue
            try:
                ok = verify(_payload(base_sha, name, entry), str(entry["signature"]), str(entry["signer"]), signers)
            except ApprovalError as e:
                problem(f"cannot verify the signature: {e}", name)
                continue
            if not ok:
                problem(f"signature is not valid for a key trusted for {entry['signer']} in the base commit's "
                        f"{SIGNERS_FILE}", name)
                continue
        out.trusted[(kind, name)] = str(entry.get("reason", ""))
    return out


def unsigned_notice(a: Approvals) -> Finding | None:
    """A warning when human-only approvals are being trusted without signatures."""
    if a.signing_required:
        return None
    used = sorted(f"{k} {n}" for (k, n) in a.trusted if k in HUMAN_ONLY)
    if not used:
        return None
    return Finding(WARN, "<approvals>", "approval",
                   f"{len(used)} approval(s) for tests, capabilities or protected files are unsigned "
                   f"({', '.join(used[:3])}{', ...' if len(used) > 3 else ''}); anyone who can write files, "
                   "including an agent, could have written them",
                   hint="review .pinbehave/accepted.json, or require signatures with `pinbehave signers add`")


def record(root: Path, base_sha: str, name: str, reason: str, *, kind: str | None = None,
           key: str | None = None, signer: str | None = None) -> Path:
    """Write an approval (signed when required or when a key is given). Locked and atomic."""
    kind = kind or infer_kind(name)
    if kind not in KINDS:
        raise ApprovalError(f"unknown approval kind {kind!r} (expected one of {', '.join(KINDS)})")
    signers = base_signers(root, base_sha)
    required = signers is not None and not (kind == "file" and name == SIGNERS_FILE and not has_keys(signers))
    entry: dict[str, Any] = {"kind": kind, "name": name, "reason": reason, "digest": digest(root, kind, name)}
    key = signing_key(root, key) if (required or key or os.environ.get("PINBEHAVE_SIGNING_KEY")) else None
    if required and not key:
        raise ApprovalError("this repository requires signed approvals: pass --key PATH, set PINBEHAVE_SIGNING_KEY, "
                            "or configure git with gpg.format=ssh and user.signingkey")
    if key:
        entry["signer"] = signer or _git_config(root, "user.email") or ""
        if not entry["signer"]:
            raise ApprovalError("no signer identity: pass --signer or set git user.email")
        entry["signature"] = sign(_payload(base_sha, name, entry), key)

    path = root / ACCEPT_FILE
    with _locked(path):
        data = {"base": base_sha, "accepted": _read(root, base_sha)}
        data["accepted"][_key(kind, name)] = entry
        _atomic_write(path, json.dumps(data, indent=2) + "\n")
    return path


def _check_dir(directory: Path) -> None:
    """Refuse to write through a symlinked .pinbehave/ folder: a cloned repository could point it anywhere."""
    if directory.is_symlink():
        raise ApprovalError(f"{directory} is a symbolic link; refusing to write approvals through it")


@contextlib.contextmanager
def _locked(path: Path) -> Iterator[None]:
    """Exclusive lock for read-modify-write of files in .pinbehave/.

    The lock file is opened without following symlinks and never truncated, so a repository that
    ships `.pinbehave/.lock` as a link can't make this overwrite another file.
    """
    _check_dir(path.parent)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.parent / ".lock"
    if lock_path.is_symlink() or (lock_path.exists() and not lock_path.is_file()):
        raise ApprovalError(f"{lock_path} is not a regular file; refusing to use it")
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
        except ImportError:  # Windows
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        yield
    finally:
        os.close(fd)


def _atomic_write(path: Path, text: str) -> None:
    """Write via a unique temp file created exclusively, then rename over the target (never follows it)."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


IDENTITY = re.compile(r"[A-Za-z0-9._%+@-]+")


def add_signer(root: Path, public_key: str, identity: str) -> Path:
    if not IDENTITY.fullmatch(identity):
        raise ApprovalError(f"invalid signer identity {identity!r}: use letters, digits and . _ % + @ - only "
                            "(usually an email address)")
    key = Path(os.path.expanduser(public_key))
    text = key.read_text().strip() if key.is_file() else public_key.strip()
    parts = text.split()
    if len(parts) < 2 or not parts[0].startswith(("ssh-", "ecdsa-", "sk-")) \
            or not re.fullmatch(r"[A-Za-z0-9+/=]+", parts[1]):
        raise ApprovalError(f"{public_key} is not an SSH public key (expected e.g. 'ssh-ed25519 AAAA...')")
    path = root / SIGNERS_FILE
    line = f'{identity} namespaces="{NAMESPACE}" {parts[0]} {parts[1]}\n'
    with _locked(path):
        existing = path.read_text() if path.exists() else (
            "# Keys trusted to sign pinbehave approvals. Read from the base commit, so changes here take\n"
            "# effect only after they are merged. Format: identity namespaces=\"pinbehave-approval\" key\n")
        if line not in existing:
            _atomic_write(path, existing.rstrip("\n") + "\n" + line)
    return path
