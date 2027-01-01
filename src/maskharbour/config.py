"""Settings, read from a TOML file and then environment variables."""

import ipaddress
import os
import sys
from dataclasses import dataclass, field, fields, replace
from pathlib import Path

from .compliance import FRAMEWORKS, strictest
from .regions import REGIONS

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

TYPES = (
    "USER", "PERSON", "EMAIL", "ORG", "HOST", "DOMAIN", "INT_IP", "PUB_IP", "MAC", "PHONE", "ADDRESS", "DOB",
    "TFN", "MEDICARE", "ABN", "ACN", "PASSPORT", "LICENCE", "BANK", "CARD",
    "SSN", "SIN", "NATIONAL_ID", "TAX_ID", "HEALTH_ID", "HEALTH_DATE", "AADHAAR", "IBAN", "SAD",
    "VEHICLE", "GEO", "POSTCODE", "IMSI", "IMEI", "ICCID", "SECRET", "CUSTOM", "ENCODED", "LITERAL",
)
ACTIONS = ("mask", "redact", "keep")  # for logs
CHAT_ACTIONS = ("mask", "redact", "block", "keep")  # block refuses the whole message
# Secrets are destroyed, not stored. Public IPs stay visible: they are usually attacker evidence.
DEFAULT_ACTIONS = {
    **dict.fromkeys(TYPES, "mask"),
    "SECRET": "redact", "SAD": "redact",
    "PUB_IP": "keep", "HEALTH_DATE": "keep", "POSTCODE": "keep",
}  # fmt: skip


CHAT_DEFAULTS = {**DEFAULT_ACTIONS, "PUB_IP": "mask"}


class ConfigError(ValueError):
    pass


@dataclass
class Settings:
    internal_domains: list[str] = field(default_factory=list)
    internal_networks: list[str] = field(default_factory=list)
    custom_terms: list[str] = field(default_factory=list)
    directory_file: str = ""  # lines like "USER,sarah.nguyen"
    directory_text: str = ""  # the same, set from the web page
    regions: list[str] = field(default_factory=lambda: list(REGIONS))
    frameworks: list[str] = field(default_factory=list)
    actions: dict[str, str] = field(default_factory=dict)
    chat_actions: dict[str, str] = field(default_factory=dict)
    mode: str = "logs"  # set by for_chat(), not by hand
    ner: str = "auto"  # auto | on | off
    data_dir: str = "~/.maskharbour"
    ttl_hours: float = 720.0
    max_chars: int = 200_000
    max_file_mb: int = 250  # largest log file to upload, also after unpacking
    llm_provider: str = "ollama"  # ollama | openai
    llm_url: str = "http://127.0.0.1:11434"
    llm_model: str = "llama3.2"
    llm_api_key: str = ""
    llm_timeout: float = 300.0
    llm_context: int = 8192
    llm_max_answer: int = 900  # tokens; stops a model that never finishes
    llm_think: bool = False  # hidden reasoning is very slow without a GPU
    allow_remote_llm: bool = False
    llm_max_parts: int = 10  # long logs are split into this many model calls at most
    require_mfa: bool = True
    idle_minutes: int = 15
    llm_platform: str = ""  # such as claude/model-name: use a connected platform for log analysis
    ollama_context: int = 8192
    requests_per_minute: int = 60  # chat and gateway, for each person
    webhook_url: str = ""
    backup_dir: str = ""  # empty means a "backups" folder inside data_dir
    backup_every: str = "off"  # off | daily | weekly
    backup_keep: int = 14
    backup_passphrase: str = ""
    report_every: str = "off"  # off | daily | weekly, sent to email destinations
    sso_issuer: str = ""
    sso_client_id: str = ""
    sso_client_secret: str = ""
    sso_domains: list[str] = field(default_factory=list)
    sso_role: str = "member"
    sso_only: bool = False
    public_url: str = ""  # such as https://maskharbour.example.com
    allowed_hosts: list[str] = field(
        default_factory=lambda: ["localhost", "127.0.0.1", "[::1]"]
    )

    def __post_init__(self) -> None:
        for name, action in self.actions.items():
            if name not in TYPES or action not in ACTIONS:
                raise ConfigError(f"Unknown action setting: {name} = {action}")
        if self.actions.get("LITERAL", "mask") != "mask":
            raise ConfigError("LITERAL must stay 'mask': it blocks forged tokens")
        for name, action in self.chat_actions.items():
            if name not in TYPES or action not in CHAT_ACTIONS:
                raise ConfigError(f"Unknown chat action: {name} = {action}")
        if self.chat_actions.get("LITERAL", "mask") != "mask":
            raise ConfigError("LITERAL must stay 'mask': it blocks forged tokens")
        for name in ("backup_every", "report_every"):
            if getattr(self, name) not in ("off", "daily", "weekly"):
                raise ConfigError(f"{name} must be off, daily or weekly")
        if self.sso_role not in ("member", "analyst", "auditor"):
            raise ConfigError("sso_role must be member, analyst or auditor")
        for name, low, high in (("requests_per_minute", 1, 10_000), ("max_file_mb", 1, 4000), ("ollama_context", 2048, 1_000_000), ("backup_keep", 1, 1000)):
            if not low <= getattr(self, name) <= high:
                raise ConfigError(f"{name} must be from {low} to {high}")
        for name in ("sso_issuer", "public_url"):
            url = getattr(self, name).rstrip("/")
            if url and not (url.startswith("https://") or (name == "public_url" and url.startswith("http://localhost"))):
                raise ConfigError(f"{name} must start with https://")
            setattr(self, name, url)
        if self.ner not in ("auto", "on", "off"):
            raise ConfigError("ner must be auto, on or off")
        if self.llm_provider not in ("ollama", "openai", "anthropic"):
            raise ConfigError("llm_provider must be ollama, openai or anthropic")
        if self.ttl_hours <= 0:
            raise ConfigError("ttl_hours must be more than 0")
        try:
            for net in self.internal_networks:
                ipaddress.ip_network(net)
        except ValueError as exc:
            raise ConfigError(f"Bad internal network: {exc}") from None
        self.internal_domains = [d.lower().strip(".") for d in self.internal_domains if d.strip()]
        if bad := set(self.regions) - set(REGIONS):
            raise ConfigError(f"Unknown regions: {', '.join(sorted(bad))}")
        if bad := set(self.frameworks) - set(FRAMEWORKS):
            raise ConfigError(f"Unknown frameworks: {', '.join(sorted(bad))}")
        if not 1 <= self.idle_minutes <= 1440:
            raise ConfigError("idle_minutes must be from 1 to 1440")
        mine = {**CHAT_DEFAULTS, **self.chat_actions} if self.mode == "chat" else {**DEFAULT_ACTIONS, **self.actions}
        self._effective = strictest(mine, self.frameworks)

    def for_chat(self) -> "Settings":
        """The same organisation settings, with the choices for ordinary writing."""
        return replace(self, mode="chat", max_chars=max(self.max_chars, 400_000))

    def action(self, kind: str) -> str:
        return self._effective[kind]

    @property
    def path(self) -> Path:
        return Path(self.data_dir).expanduser()


def _convert(raw: str, current: object) -> object:
    if isinstance(current, bool):
        return raw.lower() in ("1", "true", "yes", "on")
    if isinstance(current, list):
        return [p.strip() for p in raw.split(",") if p.strip()]
    if isinstance(current, int | float):
        return type(current)(raw)
    return raw


def load(path: str | None = None) -> Settings:
    path = path or os.environ.get("MASKHARBOUR_CONFIG")
    data: dict = {}
    if path:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    known = {f.name for f in fields(Settings)}
    if unknown := set(data) - known:
        raise ConfigError(f"Unknown settings: {', '.join(sorted(unknown))}")
    defaults = Settings()
    for name in known - {"actions", "chat_actions", "mode"}:
        raw = os.environ.get(f"MASKHARBOUR_{name.upper()}")
        if raw is None or raw == "":
            continue
        try:
            data[name] = _convert(raw, getattr(defaults, name))
        except ValueError:
            raise ConfigError(f"MASKHARBOUR_{name.upper()} is not a valid number") from None
    return Settings(**data)
