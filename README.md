# FDBase Official Signed Registry

Lightweight, zero-source-code catalog repository for the [FDBase](https://github.com/fdbase/fdbase) ecosystem, implementing the registry contract defined in **ADR-0005** (Four-Species Customization Taxonomy & 3-Tier `.fdbpkg` Packaging).

This repository stores **only declarative metadata entries** (`entries/{plugins,templates,themes}/*.json`) and deterministic index-building / Ed25519 signing scripts. It never stores plugin source code, compiled binaries, or secrets.

- **Published Official Feed**: `https://fdbase.com/registry/index.json`
- **Detached Ed25519 Signature**: `https://fdbase.com/registry/index.json.sig` (base64-encoded 64-byte raw Ed25519 signature over the exact bytes of `index.json`)
- **Upstream Repositories**:
  - Core Platform & SDKs: [`github.com/fdbase/fdbase`](https://github.com/fdbase/fdbase)
  - Official Cloud Code Plugins: [`github.com/fdbase/plugins`](https://github.com/fdbase/plugins)
  - Official Zero-Code Templates & Themes: [`github.com/fdbase/templates`](https://github.com/fdbase/templates)
  - Cross-Platform Desktop & Edge Daemon: [`github.com/fdbase/desktop`](https://github.com/fdbase/desktop)

---

## Directory Layout

```text
entries/
  plugins/     # Species 1: Executable code plugins (Tier 2 per-arch .fdbpkg / Tier 3 OCI)
  templates/   # Species 2: Zero-code business blueprints (Tier 1 .fdbpkg <= 16 MiB)
  themes/      # Species 3: Zero-code Tone UI theme/brand JSON (Tier 1)
scripts/
  build_index.py       # Strict validator, deterministic dist/index.json builder & Ed25519 signer/verifier
  test_build_index.py  # Unit test suite (schema, security redlines, determinism, Ed25519 round-trip)
.github/workflows/
  ci.yml               # PR & push gate (unittest + build_index.py --check)
  publish-registry.yml # Deterministic build, Ed25519 sign & Cloudflare R2 publish
```

---

## Submitting or Updating an Entry (PR Flow)

1. Fork or branch this repository and add/update a single entry file under `entries/<species>s/<slug>.json` (`schemaVersion: "fdbase.registry.entry/v1"`).
2. Follow the ADR-0005 tier boundaries:
   - **Plugins (`entries/plugins/*.json`)**:
     - `tier2`: Lightweight self-contained static binaries packaged **per OS/Arch** (`linux-amd64`, `linux-arm64`, `darwin-arm64`; never multi-arch fat bundles), optionally accompanied by an OCI container image.
     - `tier3`: Heavy runtimes (e.g. WOPI Office, Python/Docling OCR) referencing a pinned OCI image (`ghcr.io/...`) and optional lightweight control-plane `.fdbpkg` manifest.
   - **Templates (`entries/templates/*.json`)**: `tier1` only, strictly zero executable code, `maxSizeBytes <= 16777216`, declaring code plugin dependencies solely via `requiresPlugins`.
   - **Themes (`entries/themes/*.json`)**: `tier1` only, pure Tone UI `--tone-*` CSS token / brand JSON, strictly zero executable JavaScript.
3. Run local validation before opening a PR:

```bash
python3 -m unittest discover -s scripts -p "test_*.py" -v
python3 scripts/build_index.py --check
```

4. Open a PR against `main`. CI (`ci.yml`) validates every entry for schema correctness, global slug uniqueness, HTTPS artifact URLs, zero inline secrets/scripts, and deterministic `index.json` generation.
5. Once merged to `main`, `publish-registry.yml` deterministically builds `dist/index.json`, signs `dist/index.json.sig` with the repository Ed25519 signing key (`REGISTRY_SIGNING_PRIVATE_KEY`), and publishes both files to Cloudflare R2 (`https://fdbase.com/registry/`).

---

## Verifying `index.json` Locally (Ed25519)

```bash
# Build index locally
python3 scripts/build_index.py --out dist/index.json

# Verify signature against a trusted Ed25519 public key (PEM or base64 raw 32-byte key)
python3 scripts/build_index.py \
  --verify dist/index.json \
  --signature dist/index.json.sig \
  --public-key path/to/fdbase-registry-pub.pem
```

---

## Private Enterprise Mirror & Air-Gap Mode

FDBase servers aggregate extension catalogs from three sources (`catalog_loader.go`): installed instances, configured signed registry feeds, and local filesystem fallback.

- **Private Enterprise Registry Mirror**:
  1. Fork `fdbase/registry`, prune or add your internal `entries/*/*.json` pointing to your internal artifact host / private OCI registry.
  2. Generate an organization Ed25519 keypair (`openssl genpkey -algorithm ED25519 -out org-registry.pem && openssl pkey -in org-registry.pem -pubout -out org-registry.pub.pem`).
  3. Build and sign `index.json` + `index.json.sig` via `scripts/build_index.py --out dist/index.json --sign-out dist/index.json.sig` and host on any static HTTPS server or object store (S3/RustFS/R2).
  4. Configure FDBase with your feed URL and trusted Ed25519 public key.
- **Air-Gap / Offline Mode**:
  - Set `FDBASE_REGISTRY_ENABLED=false` (or omit remote feed URLs) on `fdbased`.
  - FDBase never requires internet connectivity: administrators upload signed `.fdbpkg` bundles (and for Tier 3 plugins, `docker load` offline OCI archives) directly via the Extensions Center or CLI.

---

## License

Apache-2.0 — see [LICENSE](LICENSE).
