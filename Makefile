NEO4J_PASS ?= farIntents123
INTENT     ?= int-001
REPEAT     ?= 1

.PHONY: help up down seed reset facts ground-truth test single far score

help:  ## List available commands
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

up:  ## Start Neo4j and Phoenix, wait until Neo4j is healthy
	docker compose up -d --wait neo4j
	docker compose up -d phoenix

down:  ## Stop all containers (data in ./data is kept)
	docker compose down

seed:  ## Load network/seed.cypher into Neo4j
	docker exec neo4j cypher-shell -u neo4j -p $(NEO4J_PASS) -f /import/seed.cypher

reset:  ## Wipe the Neo4j database, restart it, and reseed (fresh graph)
	docker compose stop neo4j
	docker compose rm -f neo4j
	rm -rf ./data/neo4j
	$(MAKE) up
	$(MAKE) seed

facts:  ## Print the facts the verifier sees (expect 55)
	uv run python scripts/dump_facts.py

ground-truth:  ## Build the answer keys in ground_truth/
	uv run python scripts/build_ground_truth.py

test:  ## Run the tests (no Neo4j or LLM needed)
	uv run python tests/test_core.py
	uv run python tests/test_loop.py

single:  ## Single agent, e.g.: make single INTENT=int-002 REPEAT=2
	uv run python scripts/run_single_agent_trial.py --approach single --intent $(INTENT) --repeat $(REPEAT)

far:  ## FAR Intents, e.g.: make far INTENT=int-002 REPEAT=2
	uv run python scripts/run_trial.py --approach far --intent $(INTENT) --repeat $(REPEAT)

score:  ## Score all runs into results/summary.csv
	uv run python scripts/score.py
