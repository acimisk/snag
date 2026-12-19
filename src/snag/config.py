"""User configuration, version lookup, .env loading, and API key management."""

import getpass
import json
import os
import sys
from importlib.metadata import PackageNotFoundError, version as pkg_version
from pathlib import Path

from snag.i18n import DEFAULT_LANG, SUPPORTED_LANGUAGES, msg

FALLBACK_VERSION = "0.4.3"


def get_version() -> str:
    """Return installed package version, falling back when run directly from source."""
    for dist_name in ("snag-appsec", "snag"):
        try:
            return pkg_version(dist_name)
        except PackageNotFoundError:
            continue
    return FALLBACK_VERSION

def get_config_path() -> Path:
    """Kullanıcı yapılandırma dosyası yolu (~/.config/snag/config.json)."""
    return Path.home() / ".config" / "snag" / "config.json"


def load_user_config(config_path: Path | None = None) -> dict:
    """Kaydedilmiş kullanıcı ayarlarını yükler."""
    path = config_path or get_config_path()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_user_config(config: dict, config_path: Path | None = None) -> None:
    """Kullanıcı ayarlarını kaydeder."""
    path = config_path or get_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")


def load_saved_api_key(config_path: Path | None = None) -> str:
    path = config_path or get_config_path()
    if not path.is_file():
        return ""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return str(data.get("api_key") or "").strip() if isinstance(data, dict) else ""
    except (OSError, json.JSONDecodeError):
        return ""


def save_api_key(api_key: str, config_path: Path | None = None) -> Path:
    path = config_path or get_config_path()
    data: dict = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, json.JSONDecodeError):
            pass
    data["api_key"] = api_key.strip()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def configure_api_key(lang: str = "en", config_path: Path | None = None) -> int:
    key = getpass.getpass(msg("set_key_prompt", lang)).strip()
    if not key:
        print(msg("set_key_empty", lang), file=sys.stderr)
        return 1
    saved_path = save_api_key(key, config_path=config_path)
    print(msg("set_key_saved", lang, path=saved_path))
    return 0


def resolve_language(
    cli_lang: str | None = None,
    interactive: bool = True,
    config_path: Path | None = None,
) -> str:
    """Dil önceliği: --lang > SNAG_LANG > config.json > ilk kurulum seçimi > en."""
    if cli_lang and cli_lang in SUPPORTED_LANGUAGES:
        return cli_lang

    env_lang = os.getenv("SNAG_LANG", "").strip().lower()
    if env_lang in SUPPORTED_LANGUAGES:
        return env_lang

    cfg = load_user_config(config_path)
    saved_lang = str(cfg.get("lang", "")).strip().lower()
    if saved_lang in SUPPORTED_LANGUAGES:
        return saved_lang

    if interactive and hasattr(sys.stdin, "isatty") and sys.stdin.isatty():
        try:
            choice = (
                input("Select language / Dil seçin [1: English, 2: Türkçe] (1): ")
                .strip()
                .lower()
            )
        except (EOFError, KeyboardInterrupt):
            choice = "1"
        selected = "tr" if choice in ("2", "tr", "turkish", "türkçe") else "en"
        cfg["lang"] = selected
        save_user_config(cfg, config_path)
        print(
            msg(
                "lang_saved",
                selected,
                name=SUPPORTED_LANGUAGES[selected],
                code=selected,
            )
        )
        return selected

    return DEFAULT_LANG


def load_env_file(env_path: Path) -> None:
    """Ekstra paket olmadan .env dosyasından ortam değişkenlerini yükler."""
    if not env_path.is_file():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def resolve_api_key(lang: str = DEFAULT_LANG) -> str:
    """GEMINI_API_KEY değerini env veya .env dosyasından bulur."""
    load_env_file(Path.cwd() / ".env")
    load_env_file(Path(__file__).resolve().parents[2] / ".env")

    api_key = os.environ.get("GEMINI_API_KEY", "").strip() or load_saved_api_key()
    if not api_key:
        print(msg("err_no_key", lang), file=sys.stderr)
        sys.exit(1)
    if not os.environ.get("GEMINI_API_KEY", "").strip():
        os.environ["GEMINI_API_KEY"] = api_key
    return api_key
