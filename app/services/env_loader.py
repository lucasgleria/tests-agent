from __future__ import annotations

from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ENV_PATH = PROJECT_ROOT / ".env"


def load_project_env(path: Path | str = DEFAULT_ENV_PATH) -> bool:
    """Load local .env values without overriding explicit process variables."""
    return load_dotenv(Path(path), override=False)
