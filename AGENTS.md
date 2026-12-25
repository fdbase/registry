# AGENTS.md — FDBase Official Signed Registry

`fdbase/registry` is a **zero-source-code, declarative metadata catalog** for the FDBase ecosystem (ADR-0005). It stores only entry JSON manifests and deterministic index/Ed25519 tooling — never plugin binaries, source code, or secrets.

## Structure
- `entries/plugins/*.json` — Species 1 executable plugins (`tier2` per-arch `.fdbpkg <= 50 MiB` + optional OCI; `tier3` pinned OCI `@sha256`).
- `entries/templates/*.json` — Species 2 zero-code blueprints (`tier1` `.fdbpkg <= 16 MiB`, dependencies via `requiresPlugins` only).
- `entries/themes/*.json` — Species 3 zero-code Tone UI themes (`tier1` `.fdbpkg` / `themeJson <= 16 MiB`, zero JS/CSS injection).
- `scripts/build_index.py` — Strict validator, deterministic `dist/index.json` builder, Ed25519 signer/verifier, and `--verify-live-urls` checker.
- `scripts/check-registry-hygiene.py` — Verifies 100% 40-char SHA-pinned Actions, zero secrets/local paths, and valid Markdown links.
- `scripts/test_build_index.py` — Offline deterministic unit test suite (zero external dependencies; stdlib + `openssl`).

## Hard Redlines (Fail-Closed)
1. **Trusted HTTPS/OCI Origins Only**: Official entries MUST pin URLs to `https://github.com/fdbase/...` or `https://fdbase.com/...` and OCI images to `ghcr.io/fdbase/...`.
2. **Published Completeness**: Every `status: "published"` entry MUST declare valid SemVer, lowercase 64-hex `sha256`, positive integer `sizeBytes` within tier cap (`<= 16 MiB` Tier 1, `<= 50 MiB` Tier 2), and pinned `sha256:<64-hex>` OCI digest when OCI is declared.
3. **Zero Code in Tier 1 & Zero Secrets/XSS Everywhere**: Templates and themes MUST NOT declare `oci`, `binaries`, `scripts`, `js`, or `wasm`; no entry may contain `<script`, `javascript:`, secrets, or local filesystem paths.
4. **Deterministic Output**: Repeated runs of `build_index.py` MUST produce byte-identical `index.json` so Ed25519 detached signatures (`index.json.sig`) remain reproducible.
5. **100% SHA-Pinned Deterministic CI (Org DECISIONS #23)**: Every `uses:` in `.github/workflows/*.yml` MUST pin a 40-char commit SHA with minimal `permissions: contents: read`. All CI runs strictly on GitHub-hosted `ubuntu-latest` runners with deterministic automated gates only (zero always-on AI code review gates, zero self-hosted runners). Never commit private signing keys or R2 credentials.

## Required Validation Commands
```bash
python3 -m unittest discover -s scripts -p "test_*.py" -v
python3 scripts/check-registry-hygiene.py
python3 scripts/build_index.py --check --out dist/index.json
# Optional live HTTP HEAD verification (used in weekly verify-links.yml, never in offline unit tests):
python3 scripts/build_index.py --check --verify-live-urls
```
