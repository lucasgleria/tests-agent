# Model Configuration

## Default Mode

The default analyzer is deterministic and offline. It does not call an LLM during normal CLI, API, web, or evaluation flows.

This default is intentional for TCC reproducibility:

- Same input produces the same status and priority.
- Tests can run offline.
- Evaluation metrics are stable.

## Optional Agno LLM Analysis

`app/agents/cyber_agent.py` can build an Agno agent shell with OpenAIChat or Ollama when configured. The CLI and API can use this as an experimental LLM-assisted analysis mode.

Install the optional dependency:

```powershell
pip install -e .[llm]
```

For Ollama support, install:

```powershell
pip install -e .[llm,local]
```

Set environment variables:

```powershell
$env:OPENAI_API_KEY="..."
$env:CYBER_AGENT_MODEL="openai:gpt-4.1-mini"
```

For a local Ollama instance:

```powershell
$env:CYBER_AGENT_MODEL="ollama:llama3.1"
```

You can also store the same values in the project `.env` file:

```env
OPENAI_API_KEY="..."
CYBER_AGENT_MODEL="openai:gpt-4.1-mini"
```

CLI, API, and Streamlit load the project `.env` automatically. Existing process environment variables still take precedence over `.env` values.

Accepted `CYBER_AGENT_MODEL` examples:

```text
openai:gpt-4.1-mini
ollama:llama3.1
gpt-4.1-mini
deterministic
off
none
```

`deterministic`, `off`, `none`, or an empty value keeps the Agno shell model unset.

## Current Limitation

The implemented LLM path is hybrid and experimental. Deterministic scoring still builds the baseline context, then the model must return strict JSON matching the `AnalysisResult` structure. The output is structurally validated before report rendering.

The default evaluation path still uses deterministic analysis. This avoids mixing non-deterministic model output into the current TCC baseline metrics.

## Usage

CLI:

```powershell
python -m app.interfaces.cli analyze-text "Internal low severity note." --llm --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_findings.csv --llm --no-save
python -m app.interfaces.cli analyze-cve CVE-2024-12345 --llm --no-save
```

API requests can set:

```json
{
  "use_llm": true
}
```

Streamlit:

```powershell
streamlit run app/interfaces/web.py
```

Use the "Use experimental LLM analysis" checkbox in the Text, File, or CVE tab.

If `CYBER_AGENT_MODEL` is missing, the request fails with a clear configuration error. OpenAI selections also require `OPENAI_API_KEY`; Ollama selections require the optional local dependency and a reachable Ollama model.

## Security Note

Only enable an external model provider for data you are authorized to send to that provider. Do not submit secrets, credentials, sensitive production records, or confidential customer data unless your environment and policies explicitly permit it.
