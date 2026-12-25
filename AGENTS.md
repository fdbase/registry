# FDBase Official Signed Registry (`fdbase/registry`)

Zero-source-code declarative metadata catalog (`ADR-0005`): entry JSON manifests + deterministic index/Ed25519 tooling only (never binaries, source code, or secrets).

## Structure
- `entries/plugins/*.json`: Species 1 (`tier2` per-arch `.fdbpkg <= 50 MiB` + optional OCI; `tier3` pinned OCI `@sha256`).
- `entries/templates/*.json`: Species 2 (`tier1 <= 16 MiB`, deps via `requiresPlugins` only).
- `entries/themes/*.json`: Species 3 (`tier1` `.fdbpkg`/`themeJson <= 16 MiB`, zero JS/CSS injection).
- `presets/*.json`: Declarative ADR-0014 preset pointer manifests (`mode: opc|enterprise`, `builtin_modules`, `plugins`, `templates`, `theme`; strictly zero embedded code/artifacts).
- `scripts/`: `build_index.py` (validator, deterministic `dist/index.json`, Ed25519 sign/verify, `--verify-live-urls`), `check-registry-hygiene.py` (40-char SHA Actions, secrets/paths, MD links), `test_build_index.py` (offline stdlib + `openssl`).

## Hard Redlines (Fail-Closed)
1. **Trusted Origins**: URLs strictly `https://github.com/fdbase/...` or `https://fdbase.com/...`; OCI strictly `ghcr.io/fdbase/...`.
2. **Published Completeness**: Valid SemVer, lowercase 64-hex `sha256`, positive int `sizeBytes` within cap (`<= 16 MiB` T1, `<= 50 MiB` T2), pinned `sha256:<64-hex>` OCI digest when declared.
3. **Zero Code / Secrets / XSS**: Templates/themes forbid `oci`/`binaries`/`scripts`/`js`/`wasm`; no `<script`, `javascript:`, secrets, or local paths anywhere.
4. **Determinism & CI (`DECISIONS #23`)**: Byte-identical `index.json` for reproducible `index.json.sig`; 100% 40-char SHA-pinned `uses:` (`permissions: contents: read`), `ubuntu-latest` deterministic CI only (no AI review / self-hosted runners); never commit signing keys or R2 credentials.

## Validation
```bash
python3 -m unittest discover -s scripts -p "test_*.py" -v
python3 scripts/check-registry-hygiene.py
python3 scripts/build_index.py --check --out dist/index.json
python3 scripts/build_index.py --check --verify-live-urls  # optional live HEAD check (weekly CI only)
```
