.PHONY: help generate benchmark test check-links up-9a down-9a gcp-destroy

PYTHON ?= python3
PYTEST ?= $(PYTHON) -m pytest

help:
	@echo "MyAutoContain targets:"
	@echo "  make generate     - Generate deterministic seed=42 telemetry into generated/"
	@echo "  make benchmark    - Run 5-config adaptive benchmark (<5s, virtual tarpit time)"
	@echo "  make test         - Run pure-Python pytest suite (<15s, no Docker required)"
	@echo "  make check-links  - Verify all relative Markdown links across the repository"
	@echo "  make up-9a        - Generate mTLS certs and boot Lesson 9A local HA mesh"
	@echo "  make down-9a      - Tear down Lesson 9A local HA mesh and volumes"
	@echo "  make gcp-destroy  - Destroy optional Lesson 9B/9C/12 GCP lab resources"

generate:
	$(PYTHON) scripts/generate_telemetry.py --seed 42 --out-dir generated

benchmark:
	$(PYTHON) scripts/adaptive_harness.py --seed 42 --out generated/benchmark/scorecard.json

test:
	$(PYTEST) -q

check-links:
	$(PYTHON) scripts/check_links.py

up-9a:
	bash deployment/generate_certs.sh
	docker compose -f deployment/docker-compose.yml up -d --build --wait --wait-timeout 90

down-9a:
	docker compose -f deployment/docker-compose.yml --profile decoy down -v --remove-orphans

gcp-destroy:
	bash deployment/gcp/destroy.sh
