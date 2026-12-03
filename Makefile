# Common tasks. Everything runs locally; nothing here touches a cloud account.
PY ?= .venv/bin/python
TF_DIR := infra/terraform

.PHONY: help venv install certs run agent agent-readonly agent-auditor test test-unit lint fmt eval model eval-model audit-verify audit-anchor tf-fmt tf-validate docker-build compose-up compose-agent site clean

help:  ## list targets
	@grep -E "^[a-z-]+:.*##" $(MAKEFILE_LIST) | sed "s/:.*##/ -/"

venv:  ## create the local virtualenv (git-ignored)
	python3 -m venv .venv

install: venv  ## install the package with dev tools
	$(PY) -m pip install -e ".[dev]"

certs:  ## generate the throwaway dev PKI into ./certs (git-ignored)
	$(PY) scripts/gen_certs.py --out certs

run:  ## start the server on https://localhost:8443 (client certificate required)
	$(PY) run_server.py

agent:  ## run the agent as research-agent
	$(PY) -m agents.orchestrator "How do workloads reach KMS without internet egress?"

agent-readonly:  ## run the agent as readonly-agent (cannot call rag_answer)
	$(PY) -m agents.orchestrator --identity readonly-agent "How do workloads reach KMS without internet egress?"

agent-auditor:  ## verify the audit chain as the auditor identity
	$(PY) -m agents.orchestrator --identity auditor "check audit log status"

test:  ## full suite (unit + end-to-end over real mTLS + infra policy checks)
	$(PY) -m pytest -q

test-unit:  ## everything except the live-server tests
	$(PY) -m pytest -q --ignore=tests/test_e2e_mtls.py

lint:  ## ruff lint + format check
	$(PY) -m ruff check .
	$(PY) -m ruff format --check .

fmt:  ## apply ruff formatting (and terraform fmt if installed)
	$(PY) -m ruff format .
	$(PY) -m ruff check --fix .
	-command -v terraform >/dev/null && terraform -chdir=$(TF_DIR) fmt

eval:  ## retrieval evaluation: recall@k and MRR for bm25 / dense / hybrid
	$(PY) -m eval.run_retrieval_eval

model:  ## provision the optional local embedding model (the only step that downloads; run outside the boundary)
	$(PY) -m pip install ".[embeddings]"
	$(PY) scripts/fetch_embedding_model.py --out models/all-MiniLM-L6-v2

eval-model:  ## retrieval evaluation with the local MiniLM model
	$(PY) -m eval.run_retrieval_eval --embedder sentence-transformers --model-path models/all-MiniLM-L6-v2

audit-verify:  ## verify the local audit log hash chain
	$(PY) -m mcp_server.audit_cli verify logs/audit.jsonl

audit-anchor:  ## print the chain head; store it outside this host
	$(PY) -m mcp_server.audit_cli head logs/audit.jsonl

tf-fmt:  ## terraform fmt check (requires terraform)
	terraform -chdir=$(TF_DIR) fmt -check -recursive

tf-validate:  ## terraform validate without a backend (never plans or applies)
	terraform -chdir=$(TF_DIR) init -backend=false -input=false
	terraform -chdir=$(TF_DIR) validate

docker-build:  ## build the server image
	docker build -t govmcp/mcp-server:local .

compose-up: certs  ## start the server on the internal-only network
	docker compose up --build -d

compose-agent:  ## run the agent inside the enclave network
	docker compose --profile agent run --rm agent "How do workloads reach KMS without internet egress?"

site:  ## regenerate the browser demo data (site/corpus.json)
	$(PY) scripts/export_site.py

clean:  ## remove caches (keeps certs and logs)
	rm -rf .pytest_cache .ruff_cache build dist *.egg-info
	find . -name __pycache__ -type d -prune -not -path "./.venv/*" -exec rm -rf {} +
