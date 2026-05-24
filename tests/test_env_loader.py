import os
from pathlib import Path

from app.services.env_loader import load_project_env


def test_load_project_env_reads_dotenv_values(monkeypatch) -> None:
    env_path = Path("data/cache/test_env_loader.env")
    env_path.parent.mkdir(parents=True, exist_ok=True)
    env_path.write_text(
        'CYBER_AGENT_MODEL="openai:gpt-4.1-mini"\n'
        'OPENAI_API_KEY="test-key"\n',
        encoding="utf-8",
    )
    monkeypatch.delenv("CYBER_AGENT_MODEL", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    loaded = load_project_env(Path(env_path))

    assert loaded is True
    assert os.getenv("CYBER_AGENT_MODEL") == "openai:gpt-4.1-mini"
    assert os.getenv("OPENAI_API_KEY") == "test-key"

    env_path.unlink()


def test_load_project_env_does_not_override_process_values(monkeypatch) -> None:
    env_path = Path("data/cache/test_env_loader_override.env")
    env_path.parent.mkdir(parents=True, exist_ok=True)
    env_path.write_text('CYBER_AGENT_MODEL="openai:gpt-4.1-mini"\n', encoding="utf-8")
    monkeypatch.setenv("CYBER_AGENT_MODEL", "deterministic")

    load_project_env(env_path)

    assert os.getenv("CYBER_AGENT_MODEL") == "deterministic"

    env_path.unlink()
