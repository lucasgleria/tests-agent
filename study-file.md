# Guia De Estudo - CyberSec Analyst Agent

Este arquivo e um indice de estudo em portugues. Ele evita repetir o conteudo dos documentos principais.

Para uso pratico completo, leia [docs/guia_de_uso.md](docs/guia_de_uso.md).

## Objetivo Do Projeto

O projeto e um assistente defensivo para triagem de achados de seguranca. Ele recebe textos, arquivos, relatorios de scanners ou CVEs, normaliza os dados, calcula risco, explica a decisao e gera relatorios.

O foco e TCC, estudo academico e demonstracao local controlada.

## Como Estudar O Projeto

Ordem sugerida:

1. [README.md](README.md): visao geral e comandos basicos.
2. [docs/architecture.md](docs/architecture.md): estrutura interna.
3. [docs/cli_reference.md](docs/cli_reference.md): comandos da CLI.
4. [docs/api.md](docs/api.md): endpoints da API.
5. [docs/evaluation_plan.md](docs/evaluation_plan.md): metodologia de avaliacao.
6. [docs/results.md](docs/results.md): resultados atuais.
7. [docs/ethics_and_limitations.md](docs/ethics_and_limitations.md): limites defensivos.
8. [checklist.md](checklist.md): status atual e roadmap.

## Estado Atual Resumido

Implementado:

- Analise deterministica defensiva.
- CLI, API FastAPI e Web UI Streamlit.
- Relatorios Markdown, HTML, JSON e PDF.
- Historico local SQLite e PostgreSQL opcional.
- Revisao humana e exportacoes.
- Busca de conhecimento local e ChromaDB opcional.
- LLM opcional com OpenAI ou Ollama.
- Avaliacao com 50 casos, comparacao baseline vs knowledge e bundles de evidencia.
- CI com Ruff e pytest.

Fechado nesta etapa:

- Dataset ampliado com casos de racional de revisao prontos para especialista ou professor.
- Modo multiagente defensivo deterministico.

## Fluxo De Demonstracao

```powershell
python -m ruff check app tests
python -m pytest
python -m app.interfaces.cli analyze-file data/samples/sample_findings.csv --no-save
python -m app.interfaces.cli analyze-cve CVE-2024-12345 --knowledge --no-save
python -m app.interfaces.cli evaluate
python -m app.interfaces.cli compare-evaluation
python -m app.interfaces.cli evaluation-bundle --output-dir reports/generated/evaluation-bundles
streamlit run app/interfaces/web.py
```

## Conceitos Para Explicar Na Apresentacao

- O sistema e assistivo e defensivo.
- A decisao principal vem de regras deterministicas para reprodutibilidade.
- O LLM e opcional e validado estruturalmente.
- A base de conhecimento local melhora contexto, mas nao substitui revisao humana.
- Achados criticos, altos ou inconclusivos entram em fila de revisao.
- Relatorios e historico usam redacao de segredos.
- A avaliacao mede acuracia de status, prioridade, acerto exato, recusas de guardrail e tempo medio.

## Onde Encontrar Cada Assunto

- Uso diario: [docs/guia_de_uso.md](docs/guia_de_uso.md)
- Comandos: [docs/cli_reference.md](docs/cli_reference.md)
- API: [docs/api.md](docs/api.md)
- Formatos de scanner: [docs/scanner_formats.md](docs/scanner_formats.md)
- Configuracao de modelo: [docs/model_configuration.md](docs/model_configuration.md)
- TCC: [docs/tcc_notes.md](docs/tcc_notes.md)
- Roadmap: [checklist.md](checklist.md)
