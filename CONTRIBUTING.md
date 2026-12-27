# Contributing to MyAutoContain

Thank you for helping improve **MyAutoContain**! This repository is an open, defensive-only security engineering lab under Project Lighthouse.

## Ways to contribute

- **Issues:** Report broken links, unclear lesson steps, bugs in the synthetic generator/harness/mesh, or documentation gaps. Include your OS, Python version, and the exact command and output.
- **Pull Requests:** Keep PRs focused on a single topic (one lesson fix, one test improvement, or one control-plane enhancement). Clearly explain *what* changed and *how* you verified it.

## Local verification before opening a PR

Run the standard verification checks from the repository root:

```bash
# 1. Regenerate deterministic synthetic telemetry and run the fast pure-Python test suite
python3 scripts/generate_telemetry.py --seed 42 --out-dir generated
pytest -v

# 2. Verify all relative Markdown links across README.md, lessons/, and deployment/
python3 scripts/check_links.py

# 3. If you modified Terraform under deployment/gcp/terraform/, validate and run Terraform tests
terraform -chdir=deployment/gcp/terraform fmt -check
terraform -chdir=deployment/gcp/terraform validate
terraform -chdir=deployment/gcp/terraform test
```

If you changed Lesson 9A Docker Compose services or SQL schema (`deployment/`), also verify the live local mesh:

```bash
make up-9a
python3 tests/mesh_smoke.py
python3 tests/mesh_chaos.py
make down-9a
```

## Hygiene & safety rules

- **Never commit secrets or real data:** Do not commit API keys, private keys (`*.key`, `*.pem`), `.env` files, real production logs, or personally identifiable information (PII). All lab data must remain synthetic.
- **Do not commit generated artifacts:** Keep `generated/` and `practice/` out of git commits (both are gitignored).
- **Keep claims honest:** Clearly distinguish between **implemented live** controls, **simulated/offline** exercises, and **proposed extensions**. Do not hardcode pre-baked JSON reports when a runnable script can compute measured results.
- **Defensive-only scope:** Contributions must stay strictly defensive and educational. Offensive exploit payloads or tooling targeting real systems will not be accepted.
