# Agentic AI for Cybersecurity - AI Incident Intelligence Platform

PBL project: data pipeline, ML/NLP, RAG, single and multi-agent systems, memory, read-only MCP server, guardrails, explainability, evaluation, dashboard and reports over a curated archive of 395 AI-agent security incidents.
**Final report:** `report/Final_Report.pdf` (add your group names and contributions on the last page).

## Quick start
```bash
pip install -r requirements.txt
python -m spacy download en_core_web_sm
# optional, needs internet (Colab): real sentence embeddings
export EMBED_BACKEND=st          # default is the offline LSA stand-in
```
Run order (each step is deterministic, seed 42):
```bash
python -m src.preprocess          # Tasks 1-2   -> datasets/processed/
python -m src.eda                 # Task 3      -> visualizations/ (18 charts + EDA_INTERPRETATIONS.md)
python -m src.taxonomy            # Task 4      -> rag/taxonomy_kb.json/.csv
python -m src.ml                  # Task 5      -> models/, evaluation/ml_*.csv
python -m src.nlp                 # Task 6
python -m src.forecast            # Task 7
python -m evaluation.make_rag_queries && python -m rag.rag      # Task 10 (index in vector_database/)
python -m agents.prompts          # Task 8  (surrogate backend; add --real with LLM_BASE_URL for a real LLM)
python -m agents.single_agent     # Task 9 demo
python -m agents.multi_agent      # Task 11 demo
python -m mcp_server.client       # Task 13 demo (starts the local MCP server)
python -m security_tests.run_tests    # Task 14
python -m src.xai                 # Task 15
python -m evaluation.framework    # Task 16
streamlit run dashboard/app.py    # Task 17
python -m src.make_reports        # Task 18 -> reports/
python -m src.build_report        # Task 20 -> report/Final_Report.pdf
python notebooks/make_notebooks.py    # rebuilds and executes the 6 notebooks
python -m pytest -q tests
```

## Layout
| Folder | Content |
|---|---|
| `datasets/` | original CSV, processed data, NLP features |
| `notebooks/` | 6 executed notebooks (tasks 1-19) |
| `src/` | preprocessing, EDA, taxonomy, ML, NLP, forecast, XAI, risk score, reporting |
| `tools/` | 11 read-only tools shared by every agent and the MCP server |
| `agents/` | planner, prompts (8 strategies), single agent, LangGraph multi-agent |
| `rag/`, `vector_database/` | RAG code, taxonomy KB, FAISS index, chunk metadata |
| `memory/` | 6 memory types with ACL, validation and integrity tags |
| `mcp_server/` | restricted local MCP server + client |
| `guardrails/`, `security_tests/` | guards and 47 synthetic tests (mock tools, dummy secrets) |
| `evaluation/` | all result CSV/JSON, 46-scenario framework, RAG relevance judgements |
| `dashboard/` | Streamlit app |
| `reports/`, `report/`, `docs/` | 5+1 incident reports, final PDF, governance mapping, architecture, video script |

## What is real and what is a stand-in (important)
* **No LLM was run.** Planning is rule-based; Task 8 uses a labelled surrogate backend (measures evidence/structure effects only). `agents/planner.py::LLMPlanner` and `agents/prompts.py::RealLLM` call an OpenAI-compatible/Ollama endpoint (`LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`) but were **not tested** offline.
* **Embeddings** default to LSA (TF-IDF+SVD). `EMBED_BACKEND=st` uses `all-MiniLM-L6-v2`; not run offline. Re-run `src.ml`, `src.nlp`, `rag.rag` after switching.
* RAG relevance labels are single-annotator; security tests are our own synthetic cases against a naive baseline; the risk score is an unvalidated heuristic. See the report, section 1 and 13.
* Framework IDs (OWASP/ATLAS/NIST/ISO) are indicative; verify them. Dataset licence not verified.

## Security notes
No API keys are stored. All "dangerous" tools in tests are mocks; secrets are dummy strings. The MCP server is read-only, local, and blocks sockets/subprocesses. The memory integrity key in `memory/memory.py` is a demo constant: use a secret manager in real use.

## Submission checklist
- [x] Group name/roll number added
- [ ] Record the 5-10 min demo video (script: `docs/demo_video_script.md`)
- [ ] Push to GitHub (`git init`, commit, push); confirm no secrets
- [ ] Confirm the dataset licence upstream and cite it
