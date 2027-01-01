"""Command line: maskharbour <command>"""

import argparse
import json
import secrets
import socket
import sys
import time
from dataclasses import asdict, replace
from pathlib import Path

import httpx

from . import __version__
from .backup import BackupError
from .config import ConfigError, Settings, load
from .detect import DetectionError
from .engine import LeakGuardError, Shield
from .llm import LLMError, is_local
from .masker import Refused
from .vault import CaseNotFound, VaultError


def _read(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _doctor(s: Settings) -> int:
    ok = True

    def line(good: bool, text: str, fix: str = "", required: bool = True) -> None:
        nonlocal ok
        print(("[ok]   " if good else "[fail] " if required else "[warn] ") + text)
        if not good:
            ok = ok and not required
            print("       " + fix)

    shield = Shield(s)
    line(True, f"Vault opens in {s.path}")
    line(shield.detector.ner_active, "Name detection model",
         "pip install 'maskharbour[ner]' && pip install -r model-requirement.txt", False)  # fmt: skip
    line(bool(set(s.internal_domains) - {"yourcompany.com"}), "Internal domains are set",
         "Set internal_domains, or your public company domain will stay visible", False)  # fmt: skip
    local = is_local(s.llm_url)
    line(local or s.allow_remote_llm, f"LLM address {s.llm_url} ({'local' if local else 'remote'})",
         "Start Ollama, or set allow_remote_llm = true for a remote service")  # fmt: skip
    if s.llm_provider == "ollama" and local:
        try:
            reply = httpx.get(s.llm_url.rstrip("/") + "/api/tags", timeout=5, trust_env=False)
            names = [m["name"] for m in reply.json()["models"]]
            line(True, "Ollama is running")
            wanted = s.llm_model if ":" in s.llm_model else s.llm_model + ":latest"
            line(wanted in names, f"Model {s.llm_model}",
                 f"ollama pull {s.llm_model}   (installed: {', '.join(names) or 'none'})")  # fmt: skip
        except (httpx.HTTPError, ValueError, KeyError):
            line(False, "Ollama is running", "Start it with: ollama serve")
    return 0 if ok else 1


def _serve(s: Settings, args: argparse.Namespace) -> int:
    import uvicorn

    from .api import create_app

    if bool(args.tls_cert) != bool(args.tls_key):
        raise ConfigError("Give both --tls-cert and --tls-key")
    local = args.host in ("127.0.0.1", "localhost", "::1")
    if not local and not args.tls_cert and not args.behind_proxy:
        raise ConfigError("Passwords would travel unencrypted. Use --tls-cert and --tls-key, or --behind-proxy if a proxy adds HTTPS")
    exposure = "tls" if args.tls_cert else "proxy" if args.behind_proxy else "local"
    with socket.socket(socket.AF_INET6 if ":" in args.host else socket.AF_INET) as probe:  # before a second copy touches the data
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((args.host, args.port))
        except OSError as exc:
            raise ConfigError(
                f"Port {args.port} could not be opened ({exc.strerror}). If MaskHarbour is already running, stop it with Ctrl+C, "
                f"or on Linux run: fuser -k {args.port}/tcp"
            ) from None
    app = create_app(s, exposure, args.syslog_host)
    where = f"{'https' if args.tls_cert else 'http'}://{args.host}:{args.port}"
    print(f"MaskHarbour {__version__} on {where}", file=sys.stderr)
    if code := app.state.service.auth.setup_code:
        print(f"\nFirst start. Open the page and use this setup code: {code}\n", file=sys.stderr)
    uvicorn.run(
        app, host=args.host, port=args.port, access_log=False, log_level="warning", server_header=False,
        ssl_certfile=args.tls_cert, ssl_keyfile=args.tls_key,
    )  # fmt: skip
    return 0


def _reset_user(s: Settings, name: str) -> int:
    """For an admin who lost their phone or password. Needs access to the server itself."""
    from .auth import Auth
    from .store import Store

    store = Store(s.path, Shield(s).vault.master)
    auth = Auth(store)
    user = store.one("SELECT id FROM users WHERE name=?", name)
    if not user:
        raise ConfigError(f"No user called {name}")
    temporary = secrets.token_urlsafe(12) + "7a"
    auth.set_password(user["id"], temporary, must_change=True)
    auth.reset_mfa(user["id"])
    store.audit("server console", "user.reset", user=name)
    print(f"Temporary password for {name}: {temporary}")
    return 0


def _passphrase() -> str:
    import getpass
    import os

    return os.environ.get("MASKHARBOUR_BACKUP_PASSPHRASE") or getpass.getpass("Backup passphrase: ")


def _data(args: argparse.Namespace, s: Settings) -> int:
    from . import backup

    if args.command == "import-logshield":
        backup.import_logshield(Path(args.folder).expanduser(), s.path)
        print(f"Copied to {s.path}. LogShield's own data was not changed. Sign in with the same name, password and authenticator app.")
        return 0
    if args.command == "backup":
        from .store import Store

        master = Shield(s).vault.master
        saved = Store(s.path, master).settings()
        folder = args.folder or saved.get("backup_dir") or s.backup_dir or s.path / "backups"
        print(backup.create(s.path, master, Path(folder).expanduser(), saved.get("backup_passphrase") or s.backup_passphrase or _passphrase()))
        return 0
    about, _ = backup.opened(Path(args.file), phrase := _passphrase())
    print(f"Backup from {time.strftime('%Y-%m-%d %H:%M', time.localtime(about['created']))}, version {about['version']}, is complete")
    if args.command == "restore-backup":
        if aside := backup.restore(Path(args.file), phrase, s.path):
            print(f"The data that was here before is in {aside}")
        print("Restored. Start MaskHarbour again.")
    return 0


def _run(args: argparse.Namespace) -> int:
    s = load(args.config)
    if args.command in ("backup", "check-backup", "restore-backup", "import-logshield"):
        return _data(args, s)
    if args.command == "serve":
        return _serve(s, args)
    if args.command == "reset-user":
        return _reset_user(s, args.name)
    if args.command == "doctor":
        return _doctor(s)
    shield = Shield(s)
    if args.command == "mask" and args.chat:
        from .masker import Masker
        from .vault import MemoryCase

        print(Masker(s).mask(MemoryCase(), _read(args.file))[0].rstrip("\n"))
    elif args.command == "mask":
        out = shield.mask(_read(args.file), args.case)
        if args.json:
            print(json.dumps(asdict(out), ensure_ascii=False))
        else:
            print(out.text, end="" if out.text.endswith("\n") else "\n")
            print(f"case: {out.case_id}  hidden: {sum(out.counts.values())}", file=sys.stderr)
    elif args.command == "restore":
        r = shield.restore(_read(args.file), args.case, trusted=args.trusted)
        print(r.text, end="" if r.text.endswith("\n") else "\n")
        if r.unknown:
            print(f"Not restored, unknown: {', '.join(sorted(set(r.unknown)))}", file=sys.stderr)
        if r.blocked_in_links:
            print(f"Not restored, inside a link: {', '.join(sorted(set(r.blocked_in_links)))}", file=sys.stderr)
    elif args.command == "analyze":
        if args.model:
            shield.settings = replace(s, llm_model=args.model)
        a = shield.analyze(_read(args.file), args.question, args.case)
        if args.json:
            print(json.dumps(asdict(a), ensure_ascii=False, indent=2))
        else:
            print(f"{a.answer['verdict'].upper()} ({a.answer['severity']})\n\n{a.answer['summary']}")
            for title, key in (("Evidence", "evidence"), ("Next steps", "recommended_actions")):
                if a.answer[key]:
                    print(f"\n{title}\n" + "\n".join(f"- {x}" for x in a.answer[key]))
            print(f"case: {a.case_id}  hidden: {sum(a.counts.values())}", file=sys.stderr)
            if a.blocked_in_links:
                print(f"Warning: the LLM put {', '.join(a.blocked_in_links)} inside a link", file=sys.stderr)
    elif args.command == "delete":
        if not shield.vault.delete(args.case, "local"):
            raise CaseNotFound(args.case)
        print("Deleted")
    elif args.command == "purge":
        print(f"Deleted {shield.vault.purge()} expired cases")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser("maskharbour", description="Mask personal data in security logs before an AI sees them.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--config", help="path to a TOML settings file")
    sub = p.add_subparsers(dest="command", required=True)
    c = sub.add_parser("mask", help="hide sensitive values")
    c.add_argument("file", nargs="?", default="-")
    c.add_argument("--case", help="add to an existing case")
    c.add_argument("--json", action="store_true")
    c.add_argument("--chat", action="store_true", help="use the rules for ordinary writing. Nothing is stored")
    c = sub.add_parser("restore", help="put real values back")
    c.add_argument("file", nargs="?", default="-")
    c.add_argument("--case", required=True)
    c.add_argument("--trusted", action="store_true", help="also restore inside links; never use on LLM output")
    c = sub.add_parser("analyze", help="mask, ask the LLM, and restore its answer")
    c.add_argument("file", nargs="?", default="-")
    c.add_argument("--question", default="")
    c.add_argument("--case")
    c.add_argument("--model")
    c.add_argument("--json", action="store_true")
    c = sub.add_parser("delete", help="delete a case and its values")
    c.add_argument("--case", required=True)
    sub.add_parser("purge", help="delete expired cases")
    sub.add_parser("doctor", help="check the installation")
    c = sub.add_parser("serve", help="start the web page and API")
    c.add_argument("--host", default="127.0.0.1")
    c.add_argument("--port", type=int, default=8100)
    c.add_argument("--tls-cert", help="certificate file, turns on HTTPS")
    c.add_argument("--tls-key", help="private key file")
    c.add_argument("--behind-proxy", action="store_true", help="a proxy in front already adds HTTPS")
    c.add_argument("--syslog-host", default="127.0.0.1", help="address for syslog sources to listen on")
    c = sub.add_parser("backup", help="write an encrypted backup")
    c.add_argument("--folder", help="where to put it")
    c = sub.add_parser("check-backup", help="check that a backup can be opened")
    c.add_argument("file")
    c = sub.add_parser("restore-backup", help="replace the data with a backup. Stop MaskHarbour first")
    c.add_argument("file")
    c = sub.add_parser("import-logshield", help="copy accounts, cases and settings from LogShield")
    c.add_argument("--folder", default="~/.logshield")
    c = sub.add_parser("reset-user", help="give a user a temporary password and clear two-factor sign-in")
    c.add_argument("name")
    try:
        return _run(p.parse_args(argv))
    except CaseNotFound:
        print("error: case not found or expired", file=sys.stderr)
    except (BackupError, Refused, ConfigError, DetectionError, LeakGuardError, LLMError, VaultError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
