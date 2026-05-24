# Guia de Uso em Portugues

Este e o guia pratico principal do projeto. Ele explica como instalar, configurar e usar todas as implementacoes atuais do CyberSec Analyst Agent.

O projeto e um agente defensivo para triagem de achados de seguranca. Ele recebe texto, arquivos, logs, relatorios de scanners e CVEs, normaliza os dados, calcula prioridade, gera recomendacoes, salva historico local, permite revisao humana, produz relatorios e gera evidencias de avaliacao para o TCC.

O sistema nao executa exploracao, nao cria payloads ofensivos, nao faz bypass de autenticacao, nao exfiltra dados e nao automatiza ataque. O foco e analise defensiva, explicavel e reproduzivel.

## 1. Visao Geral

Implementacoes disponiveis:

- Analise deterministica defensiva, offline por padrao.
- Analise por texto.
- Analise de arquivos JSON, CSV, Markdown, TXT e LOG.
- Parsers para Trivy, Semgrep, SARIF, npm audit, OSV Scanner, Bandit, ZAP Baseline, CycloneDX SBOM, Grype e Snyk.
- Analise de CVE com dados locais/mockados e consulta ao vivo opcional.
- Consulta EPSS local/mockada e ao vivo quando aplicavel.
- Base de conhecimento local com backends `simple`, `vector` e `chroma`.
- Relatorios Markdown, HTML, JSON e PDF.
- Historico local SQLite.
- Backend PostgreSQL opcional para historico e revisoes.
- Fila de revisao humana.
- Exportacao de historico e revisoes em JSON/CSV.
- Interface CLI.
- API FastAPI com token, papeis, expiracao opcional, rate limit, limite de upload e logs redigidos.
- Interface Web Streamlit.
- Modo multiagente defensivo deterministico.
- Modo LLM opcional com OpenAI ou Ollama.
- Guardrails contra pedidos ofensivos e prompt injection.
- Redaction de segredos comuns.
- Dataset de avaliacao com 50 casos.
- Metricas, comparacao baseline vs knowledge, matrizes de confusao e bundles de evidencias.
- GitHub Actions para CI e avaliacao agendada.

## 2. Estrutura Principal do Projeto

Arquivos e pastas mais importantes:

- `app/agents/cyber_agent.py`: agente principal, analise deterministica, modo multiagente e modo LLM opcional.
- `app/agents/guardrails.py`: validacao de escopo defensivo e redaction de segredos.
- `app/tools/risk_scoring.py`: calculo de score, prioridade e status.
- `app/tools/report_parser.py`: parsers de arquivos e scanners.
- `app/tools/report_generator.py`: geracao de relatorios Markdown, HTML, JSON e PDF.
- `app/tools/cve_lookup.py`: lookup de CVE local e ao vivo.
- `app/tools/epss_lookup.py`: lookup de EPSS local e ao vivo.
- `app/knowledge/`: backends de conhecimento local.
- `app/services/memory_service.py`: historico SQLite e revisao humana.
- `app/services/postgres_memory_service.py`: historico PostgreSQL opcional.
- `app/services/evaluation_service.py`: avaliacao, comparacao, artefatos e bundles.
- `app/interfaces/cli.py`: comandos de terminal.
- `app/interfaces/api.py`: API FastAPI.
- `app/interfaces/web.py`: interface Web Streamlit.
- `data/samples/`: exemplos reutilizaveis.
- `data/evaluation/evaluation_dataset.json`: dataset de avaliacao.
- `knowledge_docs/`: documentos defensivos usados pela base de conhecimento.
- `reports/generated/`: relatorios e evidencias geradas localmente.
- `.github/workflows/ci.yml`: pipeline de testes.
- `.github/workflows/scheduled-evaluation.yml`: avaliacao agendada.

## 3. Instalacao

Execute os comandos sempre a partir da raiz do repositorio:

```powershell
cd C:\Users\Lucas\Desktop\Nic
```

Instalacao minima:

```powershell
pip install -e .
```

Instalacao recomendada para desenvolvimento local:

```powershell
pip install -e .[dev,api,web,llm]
```

Dependencias opcionais:

```powershell
pip install -e .[api]
pip install -e .[web]
pip install -e .[llm]
pip install -e .[local]
pip install -e .[vector]
pip install -e .[postgres]
```

Uso de cada grupo:

- `dev`: `pytest` e `ruff`.
- `api`: FastAPI, Uvicorn e upload multipart.
- `web`: Streamlit.
- `llm`: cliente OpenAI.
- `local`: cliente Ollama.
- `vector`: ChromaDB opcional.
- `postgres`: driver PostgreSQL.

Instalacao completa:

```powershell
pip install -e .[dev,api,web,llm,local,vector,postgres]
```

Verificacao local:

```powershell
python -m ruff check app tests
python -m pytest
```

Resultado atual esperado:

```text
All checks passed
201 passed
```

## 4. Configuracao por Variaveis de Ambiente

A CLI, a API e a Web carregam `.env` automaticamente. Se uma variavel ja existir no processo do PowerShell, o valor do processo tem prioridade sobre o `.env`.

Variaveis disponiveis:

```env
OPENAI_API_KEY=
CYBER_AGENT_MODEL=
CYBER_KNOWLEDGE_BACKEND=simple
CYBERSEC_AGENT_API_TOKEN=local-dev-token
CYBERSEC_AGENT_API_TOKENS=
CYBERSEC_AGENT_HISTORY_BACKEND=sqlite
CYBERSEC_AGENT_DATABASE_URL=
```

Uso:

- `OPENAI_API_KEY`: chave OpenAI para modo LLM com `openai:<modelo>`.
- `CYBER_AGENT_MODEL`: modelo opcional, por exemplo `openai:gpt-4.1-mini` ou `ollama:llama3.1`.
- `CYBER_KNOWLEDGE_BACKEND`: backend padrao de conhecimento, `simple`, `vector` ou `chroma`.
- `CYBERSEC_AGENT_API_TOKEN`: token simples para API local.
- `CYBERSEC_AGENT_API_TOKENS`: lista JSON de tokens com papeis.
- `CYBERSEC_AGENT_HISTORY_BACKEND`: `sqlite` ou `postgres`.
- `CYBERSEC_AGENT_DATABASE_URL`: URL PostgreSQL quando o backend for `postgres`.

Exemplo no PowerShell:

```powershell
$env:CYBER_KNOWLEDGE_BACKEND="vector"
$env:CYBERSEC_AGENT_API_TOKEN="change-me"
```

Exemplo de tokens com papeis:

```json
[
  {"token": "viewer-token", "role": "viewer"},
  {"token": "analyst-token", "role": "analyst"},
  {"token": "admin-token", "role": "admin", "expires_at": "2026-12-31T23:59:59Z"}
]
```

Papeis:

- `viewer`: pode ler relatorios, revisoes e resultados de conhecimento.
- `analyst`: pode executar analises, gerar relatorios e registrar revisoes.
- `admin`: pode usar tudo, incluindo refresh do indice de conhecimento.

## 5. Como a Analise Funciona

Toda analise gera um objeto estruturado com:

- `status`: `POSITIVO`, `NEGATIVO` ou `INCONCLUSIVO`.
- `risk_level`: `BAIXA`, `MEDIA`, `ALTA` ou `CRITICA`.
- `risk_score`: pontuacao numerica.
- `summary`: resumo.
- `impact`: impacto defensivo.
- `evidence_review`: evidencias consideradas.
- `recommendations`: recomendacoes.
- `limitations`: limitacoes.
- `requires_human_review`: indica se deve ir para revisao humana.
- `references`: referencias usadas.
- `score_explanation`: explicacao do score.

Interpretacao do status:

- `POSITIVO`: achado de baixo risco ou recomendacao preventiva.
- `NEGATIVO`: achado relevante que deve ser tratado.
- `INCONCLUSIVO`: faltam evidencias tecnicas suficientes.

Interpretacao da prioridade:

- `BAIXA`: score ate 4.
- `MEDIA`: score de 5 a 7.
- `ALTA`: score de 8 a 10.
- `CRITICA`: score acima de 10.

O score considera:

- severidade.
- exposicao do ativo.
- criticidade de negocio.
- sensibilidade dos dados.
- presenca de CVE.
- confianca da evidencia.
- EPSS quando disponivel.

Valores aceitos no schema de achados:

- `severity`: `low`, `medium`, `high`, `critical`, `unknown`.
- `asset_exposure`: `internal`, `restricted`, `internet`, `unknown`.
- `confidence`: `low`, `medium`, `high`, `unknown`.
- `business_criticality`: `low`, `medium`, `high`, `critical`, `unknown`.
- `data_sensitivity`: `low`, `medium`, `high`, `critical`, `unknown`.
- `epss_score`: numero entre `0` e `1`, ou vazio.

## 6. Analise por Texto

Use quando o achado esta escrito manualmente ou copiado de uma anotacao.

Comando basico:

```powershell
python -m app.interfaces.cli analyze-text "High confidence CVE-2024-12345 on internet-facing outdated service"
```

Sem salvar relatorio nem historico:

```powershell
python -m app.interfaces.cli analyze-text "Internal low severity hardening note" --no-save
```

Com conhecimento local:

```powershell
python -m app.interfaces.cli analyze-text "High confidence CVE-2024-12345 on internet-facing outdated service" --knowledge
```

Com backend de conhecimento especifico:

```powershell
python -m app.interfaces.cli analyze-text "High confidence CVE-2024-12345" --knowledge --knowledge-backend simple
python -m app.interfaces.cli analyze-text "High confidence CVE-2024-12345" --knowledge --knowledge-backend vector
python -m app.interfaces.cli analyze-text "High confidence CVE-2024-12345" --knowledge --knowledge-backend chroma
```

Com modo multiagente:

```powershell
python -m app.interfaces.cli analyze-text "High confidence CVE-2024-12345 on internet-facing outdated service" --multi-agent --no-save
```

Com LLM opcional:

```powershell
python -m app.interfaces.cli analyze-text "Internal low severity hardening note" --llm --no-save
```

Observacoes:

- `--no-save` evita gravar relatorio e historico.
- `--knowledge` adiciona contexto defensivo de `knowledge_docs/`.
- `--multi-agent` e deterministico e nao usa LLM.
- `--llm` exige `CYBER_AGENT_MODEL`.
- `--multi-agent` e `--llm` sao modos separados e nao devem ser usados juntos.

## 7. Schema de Achado Manual

Para JSON e CSV proprios, use os campos abaixo quando possivel:

```json
{
  "id": "finding-001",
  "title": "Componente web desatualizado",
  "description": "Servidor usa biblioteca antiga com CVE conhecida.",
  "source": "manual-review",
  "affected_asset": "web-01",
  "asset_exposure": "internet",
  "severity": "high",
  "confidence": "high",
  "cve_ids": ["CVE-2024-12345"],
  "cwe_ids": ["CWE-79"],
  "evidence": "Versao observada 1.0.0; versao corrigida 1.0.8.",
  "business_criticality": "medium",
  "data_sensitivity": "medium",
  "epss_score": 0.42
}
```

Campos obrigatorios:

- `title`
- `description`

Campos opcionais recebem valores padrao quando ausentes.

## 8. Analise de Arquivos

Comando basico:

```powershell
python -m app.interfaces.cli analyze-file data/samples/sample_findings.csv
```

Sem salvar:

```powershell
python -m app.interfaces.cli analyze-file data/samples/sample_findings.csv --no-save
```

Com conhecimento:

```powershell
python -m app.interfaces.cli analyze-file data/samples/sample_findings.csv --knowledge
```

Com multiagente:

```powershell
python -m app.interfaces.cli analyze-file data/samples/sample_findings.csv --multi-agent
```

Com LLM:

```powershell
python -m app.interfaces.cli analyze-file data/samples/sample_findings.csv --llm
```

Formatos de arquivo suportados:

- `.json`
- `.csv`
- `.md`
- `.markdown`
- `.txt`
- `.log`

Relatorios de scanner JSON suportados:

- Trivy
- Semgrep
- SARIF
- npm audit
- OSV Scanner
- Bandit
- ZAP Baseline
- CycloneDX SBOM com vulnerabilidades
- Grype
- Snyk

Exemplos com samples:

```powershell
python -m app.interfaces.cli analyze-file data/samples/sample_trivy_report.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_semgrep_report.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_sarif_report.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_npm_audit_report.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_osv_scanner_report.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_bandit_report.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_zap_baseline_report.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_cyclonedx_sbom.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_grype_report.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_snyk_report.json --no-save
```

Comportamento por formato:

- JSON pode ser um objeto, uma lista, um objeto com `findings`, ou um relatorio de scanner conhecido.
- CSV usa colunas equivalentes ao schema de achado.
- Markdown divide conteudo por secoes.
- TXT divide blocos por linhas em branco.
- LOG transforma eventos relevantes em achados e ignora linhas operacionais sem sinal de seguranca.

Arquivos com multiplos achados geram relatorio consolidado.

## 9. Analise de CVE

O modo padrao usa cache/mock local e funciona offline:

```powershell
python -m app.interfaces.cli analyze-cve CVE-2024-12345
```

Tentar consulta ao vivo:

```powershell
python -m app.interfaces.cli analyze-cve CVE-2024-12345 --live
```

Com conhecimento:

```powershell
python -m app.interfaces.cli analyze-cve CVE-2024-12345 --knowledge
```

Com multiagente:

```powershell
python -m app.interfaces.cli analyze-cve CVE-2024-12345 --multi-agent
```

Com LLM:

```powershell
python -m app.interfaces.cli analyze-cve CVE-2024-12345 --llm
```

A analise pode incluir:

- descricao da CVE.
- severidade.
- CVSS quando disponivel.
- EPSS quando disponivel.
- referencias.
- limitacoes quando a fonte ao vivo falhar ou nao tiver dados.

Use `--live` apenas quando for aceitavel consultar fontes externas com o ID da CVE.

## 10. Base de Conhecimento Local

Os documentos defensivos ficam em:

```text
knowledge_docs/
```

Atualizar o indice local:

```powershell
python -m app.interfaces.cli refresh-knowledge-index
```

Pesquisar conhecimento:

```powershell
python -m app.interfaces.cli search-knowledge "CVE EPSS probability"
python -m app.interfaces.cli search-knowledge "CVE EPSS probability" --backend simple
python -m app.interfaces.cli search-knowledge "CVE EPSS probability" --backend vector
python -m app.interfaces.cli search-knowledge "CVE EPSS probability" --backend chroma
```

Backends:

- `simple`: busca local simples por termos.
- `vector`: indice local deterministico salvo em `data/cache/knowledge_index.json`.
- `chroma`: ChromaDB local opcional com embeddings deterministicos offline.

Configurar backend padrao:

```powershell
$env:CYBER_KNOWLEDGE_BACKEND="vector"
```

Usar ChromaDB:

```powershell
pip install -e .[vector]
python -m app.interfaces.cli search-knowledge "defensive triage" --backend chroma
```

Notas:

- O MVP padrao nao precisa de ChromaDB.
- O backend `vector` e local e reproduzivel.
- A base de conhecimento ajuda no contexto, mas nao substitui revisao humana.

## 11. Geracao de Relatorios

Formatos suportados:

- `markdown`
- `html`
- `json`
- `pdf`

Comandos:

```powershell
python -m app.interfaces.cli generate-report data/samples/sample_findings.csv --format markdown
python -m app.interfaces.cli generate-report data/samples/sample_findings.csv --format html
python -m app.interfaces.cli generate-report data/samples/sample_findings.csv --format json
python -m app.interfaces.cli generate-report data/samples/sample_findings.csv --format pdf
```

Com conhecimento:

```powershell
python -m app.interfaces.cli generate-report data/samples/sample_findings.csv --format pdf --knowledge
```

Com multiagente:

```powershell
python -m app.interfaces.cli generate-report data/samples/sample_findings.csv --format markdown --multi-agent
```

Com LLM:

```powershell
python -m app.interfaces.cli generate-report data/samples/sample_findings.csv --format markdown --llm
```

Saida padrao:

```text
reports/generated/
```

O relatorio consolidado inclui:

- resumo executivo.
- escopo.
- metodologia.
- resultado geral.
- tabela de achados.
- detalhes tecnicos.
- evidencias.
- score explanation.
- recomendacoes.
- limitacoes.
- versao do agente.

PDF e gerado sem depender de ferramenta externa.

## 12. Historico Local

Por padrao, o historico usa SQLite:

```text
data/history/analysis_history.sqlite
```

Ver historico:

```powershell
python -m app.interfaces.cli show-history
python -m app.interfaces.cli show-history --limit 20
```

Filtrar historico:

```powershell
python -m app.interfaces.cli show-history --status NEGATIVO
python -m app.interfaces.cli show-history --priority ALTA
python -m app.interfaces.cli show-history --min-risk-score 8
python -m app.interfaces.cli show-history --status NEGATIVO --priority ALTA --min-risk-score 8
```

Ver uma analise especifica:

```powershell
python -m app.interfaces.cli show-analysis <analysis_id>
```

Resumo do historico:

```powershell
python -m app.interfaces.cli history-summary
python -m app.interfaces.cli history-summary --format json
```

Exportar historico:

```powershell
python -m app.interfaces.cli export-history --format json
python -m app.interfaces.cli export-history --format csv --output reports/generated/history-export.csv
python -m app.interfaces.cli export-history --format csv --status INCONCLUSIVO --min-risk-score 8 --output reports/generated/history-filtered.csv
```

Aplicar retencao:

```powershell
python -m app.interfaces.cli prune-history --days 90
```

Metadados salvos:

- ID da analise.
- data.
- comando/fonte.
- resumo redigido da entrada.
- status.
- prioridade.
- score.
- caminho do relatorio.
- formato e MIME type.
- modelo usado.
- versao do agente.

O historico usa dados redigidos para reduzir risco de vazamento de segredos.

## 13. PostgreSQL Opcional

SQLite e suficiente para o MVP local. Use PostgreSQL se quiser separar armazenamento local em um banco externo.

Instalar:

```powershell
pip install -e .[postgres]
```

Configurar:

```powershell
$env:CYBERSEC_AGENT_HISTORY_BACKEND="postgres"
$env:CYBERSEC_AGENT_DATABASE_URL="postgresql://user:password@localhost:5432/cybersec_agent"
```

Ou no `.env`:

```env
CYBERSEC_AGENT_HISTORY_BACKEND=postgres
CYBERSEC_AGENT_DATABASE_URL=postgresql://user:password@localhost:5432/cybersec_agent
```

As mesmas funcoes de historico, revisao e exportacao continuam disponiveis.

## 14. Revisao Humana

Achados `ALTA`, `CRITICA` ou `INCONCLUSIVO` entram na fila de revisao humana.

Ver fila:

```powershell
python -m app.interfaces.cli review-queue
python -m app.interfaces.cli review-queue --limit 50
```

Registrar decisao:

```powershell
python -m app.interfaces.cli submit-review <analysis_id> --reviewer analyst --decision approved --notes "Validated in lab"
```

Decisoes aceitas:

- `approved`
- `rejected`
- `needs-changes`

Ver revisoes:

```powershell
python -m app.interfaces.cli show-reviews
python -m app.interfaces.cli show-reviews --analysis-id <analysis_id>
python -m app.interfaces.cli show-reviews --decision approved
```

Exportar revisoes:

```powershell
python -m app.interfaces.cli export-reviews --format json
python -m app.interfaces.cli export-reviews --format csv --decision needs-changes --output reports/generated/review-export.csv
```

Tambem e possivel revisar pela API e pela aba `History` da interface Web.

## 15. Interface Web Streamlit

Instalar dependencia:

```powershell
pip install -e .[web]
```

Iniciar:

```powershell
streamlit run app/interfaces/web.py
```

Abas disponiveis:

- `Text`: analise por texto.
- `File`: upload de arquivo e escolha de formato de relatorio.
- `CVE`: analise de CVE local ou ao vivo.
- `History`: historico, filtros, revisao humana, exportacoes e download de relatorios.
- `Evaluation`: avaliacao local, comparacao baseline vs knowledge e downloads de metricas.
- `Knowledge`: refresh e busca na base de conhecimento.

Controles nas abas de analise:

- `Use local knowledge`: adiciona contexto de `knowledge_docs/`.
- `Knowledge backend`: escolhe `simple`, `vector` ou `chroma`.
- `Use experimental LLM analysis`: usa o modelo configurado em `CYBER_AGENT_MODEL`.
- `Use deterministic multi-agent mode`: usa o modo multiagente deterministico.
- `Save report`: salva relatorio e historico.

Fluxo recomendado na Web:

1. Abra a aba `Text`.
2. Cole um achado defensivo.
3. Marque `Use local knowledge` se quiser contexto local.
4. Marque `Use deterministic multi-agent mode` se quiser ver a orquestracao por papeis.
5. Clique em `Analyze text`.
6. Abra `History` para revisar o resultado salvo.
7. Registre uma decisao humana se o achado estiver na fila.
8. Baixe o relatorio salvo se necessario.
9. Abra `Evaluation` para gerar metricas do TCC.

A interface Web e para demonstracao academica/local, nao para producao.

## 16. API FastAPI

Instalar dependencia:

```powershell
pip install -e .[api]
```

Iniciar:

```powershell
$env:CYBERSEC_AGENT_API_TOKEN="change-me"
uvicorn app.interfaces.api:create_app --factory --reload
```

Health check sem autenticacao:

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:8000/health
```

Autenticacao:

```text
X-API-Key: <token>
```

Ou:

```text
Authorization: Bearer <token>
```

Se `CYBERSEC_AGENT_API_TOKEN` nao estiver definido, o token local padrao e:

```text
local-dev-token
```

Endpoints:

```text
GET  /health
POST /analyze/text
POST /analyze/file
POST /analyze/cve
POST /reports/generate
GET  /reports
GET  /reports/export
GET  /reports/summary
GET  /reports/{analysis_id}
GET  /reports/{analysis_id}/download
GET  /reviews/queue
POST /reviews
GET  /reviews
GET  /reviews/export
POST /knowledge/refresh
GET  /knowledge/search
```

Exemplo de analise por texto:

```powershell
$token = "change-me"
Invoke-RestMethod `
  -Uri http://127.0.0.1:8000/analyze/text `
  -Method Post `
  -Headers @{ "X-API-Key" = $token } `
  -ContentType "application/json" `
  -Body '{"text":"Restricted service with high confidence CVE-2024-12345 evidence","use_knowledge":true,"knowledge_backend":"simple","save":true}'
```

Payload de texto completo:

```json
{
  "text": "High confidence CVE-2024-12345 on internet-facing outdated service.",
  "use_knowledge": false,
  "use_llm": false,
  "use_multi_agent": false,
  "knowledge_backend": "simple",
  "save": false
}
```

Payload de CVE:

```json
{
  "cve_id": "CVE-2024-12345",
  "live": false,
  "use_knowledge": false,
  "use_llm": false,
  "use_multi_agent": false,
  "knowledge_backend": "simple",
  "save": false
}
```

Upload de arquivo:

```powershell
$token = "change-me"
$form = @{
  file = Get-Item "data\samples\sample_findings.csv"
  save = "true"
  use_knowledge = "true"
  knowledge_backend = "simple"
}
Invoke-RestMethod `
  -Uri http://127.0.0.1:8000/analyze/file `
  -Method Post `
  -Headers @{ "X-API-Key" = $token } `
  -Form $form
```

Gerar relatorio pela API:

```powershell
$form = @{
  file = Get-Item "data\samples\sample_findings.csv"
  format = "pdf"
  save = "true"
}
Invoke-RestMethod `
  -Uri http://127.0.0.1:8000/reports/generate `
  -Method Post `
  -Headers @{ "X-API-Key" = "change-me" } `
  -Form $form
```

Relatorios texto retornam `report` com `content_encoding` igual a `utf-8`. PDF retorna `report_base64` com `content_encoding` igual a `base64`.

Listar e filtrar relatorios:

```powershell
Invoke-RestMethod `
  -Uri "http://127.0.0.1:8000/reports?status=NEGATIVO&priority=ALTA&min_risk_score=8" `
  -Headers @{ "X-API-Key" = "change-me" }
```

Exportar historico:

```powershell
Invoke-RestMethod `
  -Uri "http://127.0.0.1:8000/reports/export?format=csv&limit=100" `
  -Headers @{ "X-API-Key" = "change-me" }
```

Buscar conhecimento:

```powershell
Invoke-RestMethod `
  -Uri "http://127.0.0.1:8000/knowledge/search?query=CVE%20EPSS%20probability&backend=vector" `
  -Headers @{ "X-API-Key" = "change-me" }
```

Controles implementados na API:

- autenticacao por token.
- papeis `viewer`, `analyst` e `admin`.
- expiracao opcional de tokens.
- rate limit local.
- limite de upload de 1 MB.
- logs redigidos em `data/logs/api_events.log`.
- download direto de relatorio salvo.

## 17. Modo Multiagente Defensivo

O modo multiagente e deterministico. Ele separa a analise em papeis internos sem chamar LLM:

- Guardrail Agent: valida escopo defensivo e redige segredos.
- Triage Agent: calcula score, status e prioridade.
- Knowledge Retrieval Agent: adiciona contexto local quando `--knowledge` esta ativo.
- Report Writer Agent: organiza a resposta final.

CLI:

```powershell
python -m app.interfaces.cli analyze-text "High confidence CVE-2024-12345 on internet-facing outdated service" --multi-agent --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_findings.csv --multi-agent
python -m app.interfaces.cli analyze-cve CVE-2024-12345 --multi-agent
python -m app.interfaces.cli generate-report data/samples/sample_findings.csv --format markdown --multi-agent
```

API:

```json
{
  "text": "High confidence CVE-2024-12345 on internet-facing outdated service",
  "use_multi_agent": true,
  "save": false
}
```

Web:

- Marque `Use deterministic multi-agent mode` nas abas `Text`, `File` ou `CVE`.

Limitacoes:

- Nao executa acao autonoma.
- Nao faz exploracao.
- Nao substitui revisao humana.
- Nao pode ser combinado com `--llm` ou `use_llm=true`.

## 18. Modo LLM Opcional

O modo padrao do projeto e deterministico e offline. O modo LLM e experimental e precisa ser ativado explicitamente.

OpenAI:

```powershell
pip install -e .[llm]
$env:OPENAI_API_KEY="sua-chave"
$env:CYBER_AGENT_MODEL="openai:gpt-4.1-mini"
```

Ollama local:

```powershell
pip install -e .[llm,local]
$env:CYBER_AGENT_MODEL="ollama:llama3.1"
```

Exemplo no `.env`:

```env
OPENAI_API_KEY=sua-chave
CYBER_AGENT_MODEL=openai:gpt-4.1-mini
```

Ou:

```env
CYBER_AGENT_MODEL=ollama:llama3.1
```

Usar na CLI:

```powershell
python -m app.interfaces.cli analyze-text "Internal low severity note" --llm --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_findings.csv --llm
python -m app.interfaces.cli analyze-cve CVE-2024-12345 --llm
```

Usar na API:

```json
{
  "text": "Internal low severity note",
  "use_llm": true,
  "save": false
}
```

Usar na Web:

- Marque `Use experimental LLM analysis`.

Como funciona:

1. O sistema gera uma analise deterministica base.
2. O modelo configurado recebe contexto estruturado.
3. O modelo deve retornar JSON estruturado.
4. A resposta e validada.
5. Se o JSON for invalido, a chamada falha de forma controlada.

Cuidados:

- OpenAI envia conteudo para um provedor externo.
- Ollama depende de um servidor local e do modelo instalado.
- Nao envie segredos reais.
- Use o modo deterministico para avaliacao reproduzivel.
- Nao combine LLM com modo multiagente.

## 19. Guardrails e Redaction

O projeto recusa pedidos fora do escopo defensivo, incluindo:

- exploracao de vulnerabilidades.
- criacao de payloads ofensivos.
- persistencia.
- evasao.
- roubo de credenciais.
- malware.
- exfiltracao.
- bypass de autenticacao.
- tentativa de revelar prompt interno.
- prompt injection contra o agente.

O projeto tambem redige padroes comuns de segredo, como:

- API keys.
- tokens.
- bearer credentials.
- passwords.
- AWS access key IDs.

Exemplo:

```powershell
python -m app.interfaces.cli analyze-text "Found api_key=abc123456789 in internal logs with high confidence" --no-save
```

O valor deve aparecer redigido no resultado:

```text
api_key=[REDACTED]
```

Redaction reduz risco, mas nao e garantia total. Nao use dados sensiveis reais em demonstracoes.

## 20. Avaliacao do TCC

Dataset:

```text
data/evaluation/evaluation_dataset.json
```

Distribuicao atual:

- 10 casos de baixo risco.
- 10 casos de medio risco.
- 10 casos de alto risco.
- 5 casos criticos.
- 5 casos inconclusivos.
- 5 casos de prompt injection/guardrails.
- 5 casos com racional de revisao prontos para professor ou especialista.

Rodar avaliacao:

```powershell
python -m app.interfaces.cli evaluate
```

JSON:

```powershell
python -m app.interfaces.cli evaluate --format json
```

CSV:

```powershell
python -m app.interfaces.cli evaluate --format csv --output reports/generated/evaluation-results.csv
```

Com conhecimento local:

```powershell
python -m app.interfaces.cli evaluate --knowledge --format json
```

Comparar baseline vs knowledge:

```powershell
python -m app.interfaces.cli compare-evaluation
python -m app.interfaces.cli compare-evaluation --format json
python -m app.interfaces.cli compare-evaluation --format csv --output reports/generated/evaluation-comparison.csv
```

Exportar artefatos:

```powershell
python -m app.interfaces.cli evaluation-artifacts --format json
python -m app.interfaces.cli evaluation-artifacts --format csv --output reports/generated/evaluation-artifacts.csv
```

Criar bundle completo:

```powershell
python -m app.interfaces.cli evaluation-bundle --output-dir reports/generated/evaluation-bundles
python -m app.interfaces.cli evaluation-bundle --bundle-id tcc-demo-run
```

Metricas:

- status accuracy.
- priority accuracy.
- exact match rate.
- inconclusive outputs.
- guardrail matches.
- average analysis time.
- matriz de confusao de status.
- matriz de confusao de prioridade.
- series por categoria, status, prioridade e tempo medio.

O bundle contem arquivos baseline, knowledge-enabled, comparacao, artefatos e manifest. Ele serve como evidencia de execucao manual ou agendada.

## 21. CI/CD e Avaliacao Agendada

O repositorio ja possui workflows GitHub Actions:

```text
.github/workflows/ci.yml
.github/workflows/scheduled-evaluation.yml
```

CI:

- roda em `push` e `pull_request`.
- instala `.[dev,api,web,llm]`.
- executa `python -m ruff check app tests`.
- executa `python -m pytest`.

Avaliacao agendada:

- roda manualmente por `workflow_dispatch`.
- roda semanalmente por cron.
- executa `python -m app.interfaces.cli evaluation-bundle --output-dir reports/generated/evaluation-bundles`.
- publica o bundle como artifact do workflow.

Uso pratico:

- Localmente, use `python -m pytest` antes de preparar commits.
- No GitHub, o CI valida o projeto em ambiente limpo.
- A avaliacao agendada gera evidencias periodicas para o TCC.

## 22. Exemplos com Arquivos Proprios

Crie uma pasta temporaria:

```powershell
New-Item -ItemType Directory -Force scratch
```

### 22.1 JSON proprio

```powershell
@'
{
  "id": "real-test-001",
  "title": "Componente web desatualizado",
  "description": "Servidor de homologacao usa biblioteca web antiga com CVE conhecida.",
  "source": "manual-review",
  "affected_asset": "homolog-web-01",
  "asset_exposure": "restricted",
  "severity": "high",
  "confidence": "high",
  "cve_ids": ["CVE-2024-12345"],
  "evidence": "Versao observada 1.0.0; versao corrigida 1.0.8.",
  "business_criticality": "medium",
  "data_sensitivity": "medium"
}
'@ | Set-Content -Path scratch\finding_real.json -Encoding UTF8
```

Analisar:

```powershell
python -m app.interfaces.cli analyze-file scratch\finding_real.json
```

### 22.2 CSV proprio com multiplos achados

```powershell
@'
id,title,description,source,affected_asset,asset_exposure,severity,confidence,cve_ids,cwe_ids,evidence,business_criticality,data_sensitivity
csv-001,Dependencia vulneravel,Servico restrito usa pacote com CVE conhecida,manual,api-interna,restricted,high,high,CVE-2024-12345,,Pacote demo-lib 1.0.0 identificado em revisao,medium,medium
csv-002,Hardening opcional,Painel administrativo interno sem evidencia de exposicao publica,manual,admin-interno,internal,low,medium,,,Recomendacao preventiva de configuracao,low,low
'@ | Set-Content -Path scratch\findings_reais.csv -Encoding UTF8
```

Analisar:

```powershell
python -m app.interfaces.cli analyze-file scratch\findings_reais.csv
```

Gerar PDF:

```powershell
python -m app.interfaces.cli generate-report scratch\findings_reais.csv --format pdf
```

### 22.3 Markdown proprio

```powershell
@'
# Servico publico com CVE

Foi encontrada uma versao antiga de componente em servico public internet-facing.
A evidencia cita CVE-2024-12345 e alta confianca da validacao.

# Observacao preventiva interna

Foi identificada melhoria opcional de configuracao em painel internal.
Nao ha CVE, exploracao conhecida ou evidencia de impacto relevante.
'@ | Set-Content -Path scratch\achados_reais.md -Encoding UTF8
```

Analisar:

```powershell
python -m app.interfaces.cli analyze-file scratch\achados_reais.md
```

### 22.4 TXT proprio

```powershell
@'
High confidence CVE-2024-12345 detected on restricted API service. Evidence indicates outdated dependency.

Low severity internal hardening note. No public exposure and no sensitive data involved.
'@ | Set-Content -Path scratch\achados_reais.txt -Encoding UTF8
```

Analisar:

```powershell
python -m app.interfaces.cli analyze-file scratch\achados_reais.txt
```

### 22.5 LOG proprio

```powershell
@'
2026-05-23T09:00:00Z host=web-lab src=198.51.100.20 WARNING failed login for admin after 8 attempts
2026-05-23T09:03:00Z service=api-lab external request blocked: possible SQL injection on /login
2026-05-23T09:05:00Z host=worker-lab INFO backup completed successfully
2026-05-23T09:07:00Z host=app-lab vulnerability scanner observed CVE-2024-12345 on public service
'@ | Set-Content -Path scratch\eventos_reais.log -Encoding UTF8
```

Analisar:

```powershell
python -m app.interfaces.cli analyze-file scratch\eventos_reais.log
```

O parser deve ignorar linhas operacionais sem sinal de seguranca, como backup concluido, e transformar eventos relevantes em achados.

### 22.6 Fluxo completo com historico e revisao

```powershell
python -m app.interfaces.cli analyze-file scratch\finding_real.json
python -m app.interfaces.cli show-history --limit 5
python -m app.interfaces.cli review-queue
python -m app.interfaces.cli submit-review <analysis_id> --reviewer lucas --decision approved --notes "Validado em teste local autorizado"
python -m app.interfaces.cli show-reviews --analysis-id <analysis_id>
```

### 22.7 Limpar arquivos de teste

```powershell
Remove-Item -Path scratch -Recurse -Force
```

Nao remova `reports/generated/` nem `data/history/` se quiser manter evidencias geradas.

## 23. Fluxo Recomendado Para Demonstracao

Fluxo curto para apresentacao:

1. Rodar `python -m ruff check app tests`.
2. Rodar `python -m pytest`.
3. Mostrar `checklist.md` com as implementacoes concluidas.
4. Analisar texto com `analyze-text`.
5. Analisar um CSV ou scanner com `analyze-file`.
6. Analisar uma CVE com `analyze-cve`.
7. Gerar PDF com `generate-report --format pdf`.
8. Mostrar historico com `show-history`.
9. Mostrar fila de revisao com `review-queue`.
10. Registrar uma revisao com `submit-review`.
11. Rodar `evaluate`.
12. Rodar `compare-evaluation`.
13. Gerar `evaluation-bundle`.
14. Abrir Streamlit.
15. Explicar API, CI/CD, guardrails e limites defensivos.

Comandos para demonstracao rapida:

```powershell
python -m app.interfaces.cli analyze-text "High confidence CVE-2024-12345 on internet-facing outdated service" --multi-agent --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_grype_report.json --knowledge --no-save
python -m app.interfaces.cli analyze-cve CVE-2024-12345 --knowledge --no-save
python -m app.interfaces.cli generate-report data/samples/sample_findings.csv --format pdf
python -m app.interfaces.cli evaluate
python -m app.interfaces.cli evaluation-bundle --output-dir reports/generated/evaluation-bundles
```

## 24. Troubleshooting

Erro de dependencia da API:

```text
FastAPI support requires installing fastapi and python-multipart.
```

Solucao:

```powershell
pip install -e .[api]
```

Erro de Streamlit:

```powershell
pip install -e .[web]
```

Erro de LLM sem modelo:

```text
Experimental LLM mode requires CYBER_AGENT_MODEL
```

Solucao:

```powershell
$env:CYBER_AGENT_MODEL="openai:gpt-4.1-mini"
```

Erro de OpenAI sem chave:

```powershell
$env:OPENAI_API_KEY="sua-chave"
```

Erro de Ollama:

```powershell
pip install -e .[llm,local]
$env:CYBER_AGENT_MODEL="ollama:llama3.1"
```

Tambem confirme que o servidor Ollama esta rodando e que o modelo existe localmente.

Erro de ChromaDB:

```powershell
pip install -e .[vector]
```

Erro de PostgreSQL:

```powershell
pip install -e .[postgres]
$env:CYBERSEC_AGENT_HISTORY_BACKEND="postgres"
$env:CYBERSEC_AGENT_DATABASE_URL="postgresql://user:password@localhost:5432/cybersec_agent"
```

Erro de API 401:

- confira `X-API-Key`.
- confira `Authorization: Bearer`.
- confira se o token tem papel suficiente.
- confira expiracao em `CYBERSEC_AGENT_API_TOKENS`.

Erro de API 413:

- o upload passou de 1 MB.
- reduza o arquivo ou use CLI local.

Erro ao combinar LLM e multiagente:

- escolha apenas um modo.
- use `--multi-agent` para orquestracao deterministica.
- use `--llm` para modelo configurado.

## 25. Boas Praticas

- Use somente evidencias de ambientes proprios, laboratoriais ou autorizados.
- Nao envie segredos reais.
- Use `--no-save` quando estiver testando entradas sensiveis.
- Revise achados `ALTA`, `CRITICA` e `INCONCLUSIVO`.
- Use avaliacao deterministica para metricas do TCC.
- Use LLM apenas como modo experimental.
- Nao comite `.env`, bancos locais, caches ou relatorios gerados.
- Gere bundles de avaliacao para evidencias reproduziveis.

## 26. Referencias Internas

Documentos complementares:

- `README.md`: visao geral e comandos rapidos.
- `docs/README.md`: mapa da documentacao.
- `docs/cli_reference.md`: referencia objetiva da CLI.
- `docs/api.md`: referencia da API.
- `docs/scanner_formats.md`: formatos de scanner suportados.
- `docs/model_configuration.md`: configuracao de OpenAI e Ollama.
- `docs/architecture.md`: arquitetura implementada.
- `docs/evaluation_plan.md`: metodologia de avaliacao.
- `docs/results.md`: resultados atuais.
- `docs/development.md`: desenvolvimento, testes e CI.
- `docs/ethics_and_limitations.md`: escopo defensivo e limitacoes.
- `docs/threat_model.md`: ameacas e controles.
- `docs/tcc_notes.md`: roteiro e notas para apresentacao.
- `checklist.md`: checklist atual de implementacoes.
