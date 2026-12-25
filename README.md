# FDBase Official Signed Registry

Lightweight, zero-source-code catalog repository for the [FDBase](https://github.com/fdbase/fdbase) ecosystem, implementing the registry contract defined in **ADR-0005** (Four-Species Customization Taxonomy & 3-Tier `.fdbpkg` Packaging).

This repository stores **only declarative metadata entries** (`entries/{plugins,templates,themes}/*.json`) and deterministic index-building / Ed25519 signing scripts. It never stores plugin source code, compiled binaries, or secrets.

- **Published Official Feed**: `https://fdbase.com/registry/index.json`
- **Detached Ed25519 Signature**: `https://fdbase.com/registry/index.json.sig` (base64-encoded 64-byte raw Ed25519 signature over the exact bytes of `index.json`)
- **Pinned Ed25519 Public Key**: `https://fdbase.com/registry/public.key` (also tracked in [public.key](public.key); canonical RFC 8410 SPKI PEM)
- **Agent Operating Guide**: [AGENTS.md](AGENTS.md)
- **FDBase 7-Repo Ecosystem Topology**:
  - Core Platform & SDKs: [`github.com/fdbase/fdbase`](https://github.com/fdbase/fdbase)
  - Cross-Platform Desktop & Edge Daemon: [`github.com/fdbase/desktop`](https://github.com/fdbase/desktop)
  - Pure Native Mobile (iOS / Android): [`github.com/fdbase/mobile`](https://github.com/fdbase/mobile)
  - Official Cloud Code Plugins: [`github.com/fdbase/plugins`](https://github.com/fdbase/plugins)
  - Official Zero-Code Templates & Themes: [`github.com/fdbase/templates`](https://github.com/fdbase/templates)
  - Official Signed Registry: **`github.com/fdbase/registry`** *(this repo)*
  - Official Website & R2 Edge Gateway: [`github.com/fdbase/site`](https://github.com/fdbase/site)

---

## Directory Layout

```text
AGENTS.md                  # Concise AI-agent operating rules & validation commands
entries/
  plugins/                 # Species 1: Executable code plugins (Tier 2 <= 50 MiB .fdbpkg / Tier 3 OCI)
  templates/               # Species 2: Zero-code business blueprints (Tier 1 <= 16 MiB .fdbpkg)
  themes/                  # Species 3: Zero-code Tone UI theme/brand packs (Tier 1 <= 16 MiB .fdbpkg)
scripts/
  build_index.py           # Strict validator, deterministic dist/index.json builder, Ed25519 signer & URL verifier
  check-registry-hygiene.py # SHA-pinning, zero-secret/local-path & Markdown link hygiene gate
  test_build_index.py      # Offline deterministic unit test suite (stdlib + openssl)
.github/workflows/
  ci.yml                   # Offline PR & push gate (unittest + hygiene + build_index.py --check)
  publish-registry.yml     # Deterministic build, Ed25519 sign & Cloudflare R2 publish on main
  verify-links.yml         # Weekly + manual live HTTP HEAD verification of published download URLs
```

---

## Submitting or Updating an Entry (PR Guide)

1. Branch this repository and add or update a single entry under `entries/<species>s/<slug>.json` (`schemaVersion: "fdbase.registry.entry/v1"`). The filename stem MUST match `slug`.
2. Respect ADR-0005 tier limits, trusted origins, and fail-closed `published` requirements:
   - **Trusted Origins**: Official registry URLs MUST use strict `https://` pinned to `https://github.com/fdbase/...` or `https://fdbase.com/...`, and OCI images MUST be pinned to `ghcr.io/fdbase/...` with a `sha256:<64-hex>` digest.
   - **Plugins (`entries/plugins/*.json`)**:
     - `tier2`: Self-contained per-OS/Arch `.fdbpkg` (`linux-amd64`, `linux-arm64`, `darwin-arm64`; never multi-arch fat bundles), each `sizeBytes <= 52428800` (50 MiB) with lowercase 64-hex `sha256`, plus optional pinned OCI image.
     - `tier3`: Heavy runtimes referencing a pinned `ghcr.io/fdbase/...` OCI image (`sha256:<64-hex>`) and optional `manifestUrl`.
   - **Templates (`entries/templates/*.json`)**: `tier1` only, strictly zero executable code (`oci`/`binaries`/`scripts`/`js`/`wasm` forbidden), `sizeBytes <= 16777216` (16 MiB), declaring plugin dependencies exclusively via `requiresPlugins`.
   - **Themes (`entries/themes/*.json`)**: `tier1` only, pure Tone UI `--tone-*` semantic token / brand packs (`sizeBytes <= 16777216`), strictly zero JavaScript or CSS injection.
3. Run all local gates before opening a PR:

```bash
python3 -m unittest discover -s scripts -p "test_*.py" -v
python3 scripts/check-registry-hygiene.py
python3 scripts/build_index.py --check --out dist/index.json
```

4. Optionally verify live release download URLs return HTTP `200` or `302` (never executed in offline PR CI; automated weekly in `verify-links.yml`):

```bash
python3 scripts/build_index.py --check --verify-live-urls
```

5. Open a PR against `main`. Once merged, `publish-registry.yml` deterministically builds `dist/index.json`, signs `dist/index.json.sig` with `REGISTRY_SIGNING_PRIVATE_KEY`, exports `dist/public.key`, verifies the signature and public key against `REGISTRY_SIGNING_PUBLIC_KEY` / [public.key](public.key), and publishes all three files to Cloudflare R2 (`https://fdbase.com/registry/`).

---

## Ed25519 Public Key Pinning & Local Verification

Every FDBase host or enterprise client SHOULD pin the trusted Ed25519 public key (PEM SPKI, 64-char hex, or 32-byte base64) and verify `index.json` against `index.json.sig` before accepting catalog updates:

```bash
# Build deterministic index locally
python3 scripts/build_index.py --out dist/index.json

# Verify detached signature against the pinned Ed25519 public key
python3 scripts/build_index.py \
  --verify dist/index.json \
  --signature dist/index.json.sig \
  --public-key public.key
```

Any single-byte modification to `index.json` or `index.json.sig` fails verification immediately (exit code `1`).

---

## Self-Hosted Private Enterprise Mirror & Air-Gap Mode

FDBase servers aggregate extension catalogs from three sources (`catalog_loader.go`): installed instances, an optional configured signed registry feed, and local filesystem fallback.

- **Self-Hosted Private Enterprise Mirror**:
  1. Fork `fdbase/registry` and point `entries/*/*.json` to your internal HTTPS artifact store and private OCI registry.
  2. Generate an organization Ed25519 keypair:
     ```bash
     openssl genpkey -algorithm ED25519 -out org-registry-priv.pem
     openssl pkey -in org-registry-priv.pem -pubout -out org-registry-pub.pem
     ```
  3. Validate, build, and sign your private catalog using `--allow-custom-origins` (which relaxes the `fdbase`-only origin pin while still enforcing strict HTTPS, SHA-256, tier size caps, and zero-XSS/secret checks):
     ```bash
     python3 scripts/build_index.py --allow-custom-origins --check \
       --out dist/index.json \
       --sign-out dist/index.json.sig \
       --public-key-out dist/public.key \
       --private-key org-registry-priv.pem
     ```
  4. Host `index.json`, `index.json.sig`, and `public.key` on any internal static HTTPS server or S3-compatible bucket (RustFS / MinIO / R2), set `FDBASE_REGISTRY_INDEX_URL=https://registry.internal.example/index.json`, and pin `org-registry-pub.pem` on your FDBase hosts.
- **Air-Gap / Offline Disable Mode**:
  - Set `FDBASE_REGISTRY_OFFLINE=true` (and omit `FDBASE_REGISTRY_INDEX_URL`) on `fdbased`.
  - FDBase never requires internet connectivity: administrators upload signed `.fdbpkg` bundles (and for Tier 3 plugins, `docker load` offline OCI archives) directly via the Extensions Center or CLI.

---

## License

Apache-2.0 — see [LICENSE](LICENSE).
