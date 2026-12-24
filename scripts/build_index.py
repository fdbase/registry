#!/usr/bin/env python3
"""FDBase Registry Index Validator, Deterministic Builder & Ed25519 Signer.

Zero external Python dependencies (uses stdlib + `openssl` CLI for Ed25519).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ENTRY_SCHEMA_VERSION = "fdbase.registry.entry/v1"
INDEX_SCHEMA_VERSION = "fdbase.registry.index/v1"

SPECIES_DIRS = {
    "plugin": "plugins",
    "template": "templates",
    "theme": "themes",
}

ALLOWED_TIERS = {
    "plugin": {"tier2", "tier3"},
    "template": {"tier1"},
    "theme": {"tier1"},
}

ALLOWED_CERTIFICATIONS = {"gold", "silver", "community"}
ALLOWED_PLATFORMS = {"web", "desktop", "mobile"}
ALLOWED_STATUSES = {"published", "upcoming"}
ALLOWED_PLUGIN_CATEGORIES = {"channel", "connector", "parser", "office", "tool"}
ALLOWED_THEME_SCOPES = {"brand", "user", "both"}
REQUIRED_TIER2_ARCHES = ("linux-amd64", "linux-arm64", "darwin-arm64")
MAX_TIER1_BYTES = 16 * 1024 * 1024

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,126}[a-z0-9]$")
SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
OCI_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
DOMAIN_RE = re.compile(r"^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")

FORBIDDEN_SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"/Users/[A-Za-z0-9._-]+/"),
]

FORBIDDEN_CODE_PATTERNS = [
    re.compile(r"<\s*script\b", re.IGNORECASE),
    re.compile(r"\bjavascript\s*:", re.IGNORECASE),
    re.compile(r"\bon(?:click|error|load|mouseover)\s*=", re.IGNORECASE),
]

# RFC 8410 ASN.1 DER prefixes for raw 32-byte Ed25519 keys.
ED25519_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


class ValidationError(Exception):
    """Raised when one or more registry entries fail validation."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("\n".join(errors))


def _check_https_url(value: Any, field: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not value.startswith("https://"):
        errors.append(f"{field}: must be an https:// URL")
        return
    if any(ch.isspace() for ch in value):
        errors.append(f"{field}: URL must not contain whitespace")
    if len(value) < len("https://a.b"):
        errors.append(f"{field}: URL is too short")


def _check_bilingual(value: Any, field: str, errors: list[str]) -> None:
    if not isinstance(value, dict):
        errors.append(f"{field}: must be an object with 'en' and 'zh-CN' strings")
        return
    for lang in ("en", "zh-CN"):
        v = value.get(lang)
        if not isinstance(v, str) or not v.strip():
            errors.append(f"{field}.{lang}: must be a non-empty string")


def _scan_strings(obj: Any, path: str, check_code: bool, errors: list[str]) -> None:
    if isinstance(obj, str):
        for pat in FORBIDDEN_SECRET_PATTERNS:
            if pat.search(obj):
                errors.append(f"{path}: contains forbidden secret or local path pattern ({pat.pattern})")
        if check_code:
            for pat in FORBIDDEN_CODE_PATTERNS:
                if pat.search(obj):
                    errors.append(f"{path}: contains forbidden executable/script pattern ({pat.pattern})")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _scan_strings(v, f"{path}.{k}", check_code, errors)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_strings(item, f"{path}[{idx}]", check_code, errors)


def validate_entry(
    entry: dict[str, Any],
    expected_species: str,
    expected_slug: str,
    rel_path: str,
) -> list[str]:
    errors: list[str] = []
    prefix = f"{rel_path}"

    if not isinstance(entry, dict):
        return [f"{prefix}: top-level JSON must be an object"]

    if entry.get("schemaVersion") != ENTRY_SCHEMA_VERSION:
        errors.append(f"{prefix}: schemaVersion must be '{ENTRY_SCHEMA_VERSION}'")

    species = entry.get("species")
    if species != expected_species:
        errors.append(f"{prefix}: species '{species}' does not match directory '{expected_species}'")

    slug = entry.get("slug")
    if not isinstance(slug, str) or not SLUG_RE.match(slug):
        errors.append(f"{prefix}: slug '{slug}' must match {SLUG_RE.pattern}")
    elif slug != expected_slug:
        errors.append(f"{prefix}: slug '{slug}' must match filename '{expected_slug}.json'")

    entry_id = entry.get("id")
    if not isinstance(entry_id, str) or not ID_RE.match(entry_id):
        errors.append(f"{prefix}: id '{entry_id}' must be a valid reverse-domain/dot identifier")

    version = entry.get("version")
    if not isinstance(version, str) or not SEMVER_RE.match(version):
        errors.append(f"{prefix}: version '{version}' must be valid SemVer")

    min_host = entry.get("minHostVersion")
    if not isinstance(min_host, str) or not SEMVER_RE.match(min_host):
        errors.append(f"{prefix}: minHostVersion '{min_host}' must be valid SemVer")

    tier = entry.get("tier")
    allowed_tiers = ALLOWED_TIERS.get(expected_species, set())
    if tier not in allowed_tiers:
        errors.append(f"{prefix}: tier '{tier}' invalid for species '{expected_species}' (allowed: {sorted(allowed_tiers)})")

    status = entry.get("status")
    if status not in ALLOWED_STATUSES:
        errors.append(f"{prefix}: status '{status}' must be one of {sorted(ALLOWED_STATUSES)}")

    cert = entry.get("certification")
    if cert not in ALLOWED_CERTIFICATIONS:
        errors.append(f"{prefix}: certification '{cert}' must be one of {sorted(ALLOWED_CERTIFICATIONS)}")

    lic = entry.get("license")
    if not isinstance(lic, str) or not lic.strip():
        errors.append(f"{prefix}: license must be a non-empty SPDX identifier")

    _check_bilingual(entry.get("name"), f"{prefix}.name", errors)
    _check_bilingual(entry.get("description"), f"{prefix}.description", errors)
    _check_https_url(entry.get("repository"), f"{prefix}.repository", errors)

    platforms = entry.get("platforms")
    if not isinstance(platforms, list) or not platforms or not all(p in ALLOWED_PLATFORMS for p in platforms):
        errors.append(f"{prefix}.platforms: must be a non-empty subset of {sorted(ALLOWED_PLATFORMS)}")
    elif len(set(platforms)) != len(platforms):
        errors.append(f"{prefix}.platforms: must not contain duplicates")

    artifacts = entry.get("artifacts")
    if not isinstance(artifacts, dict):
        errors.append(f"{prefix}.artifacts: must be an object")
        artifacts = {}

    if expected_species == "plugin":
        cat = entry.get("category")
        if cat not in ALLOWED_PLUGIN_CATEGORIES:
            errors.append(f"{prefix}.category: must be one of {sorted(ALLOWED_PLUGIN_CATEGORIES)}")

        egress = entry.get("egressDomains", [])
        if not isinstance(egress, list):
            errors.append(f"{prefix}.egressDomains: must be a list of domain patterns")
        else:
            for d in egress:
                if not isinstance(d, str) or not DOMAIN_RE.match(d):
                    errors.append(f"{prefix}.egressDomains: invalid hostname/wildcard '{d}'")

        if tier == "tier2":
            fdbpkg = artifacts.get("fdbpkg")
            if not isinstance(fdbpkg, dict):
                errors.append(f"{prefix}.artifacts.fdbpkg: tier2 plugins must declare per-arch fdbpkg map")
            else:
                for arch in REQUIRED_TIER2_ARCHES:
                    asset = fdbpkg.get(arch)
                    if not isinstance(asset, dict):
                        errors.append(f"{prefix}.artifacts.fdbpkg.{arch}: required for tier2 plugins")
                        continue
                    _check_https_url(asset.get("url"), f"{prefix}.artifacts.fdbpkg.{arch}.url", errors)
                    sha = asset.get("sha256")
                    if status == "published":
                        if not isinstance(sha, str) or not SHA256_RE.match(sha):
                            errors.append(f"{prefix}.artifacts.fdbpkg.{arch}.sha256: published asset requires 64-hex sha256")
                    elif sha is not None and (not isinstance(sha, str) or not SHA256_RE.match(sha)):
                        errors.append(f"{prefix}.artifacts.fdbpkg.{arch}.sha256: must be null (upcoming) or 64-hex sha256")
            oci = artifacts.get("oci")
            if oci is not None:
                _validate_oci(oci, f"{prefix}.artifacts.oci", status, errors)
        elif tier == "tier3":
            oci = artifacts.get("oci")
            if not isinstance(oci, dict):
                errors.append(f"{prefix}.artifacts.oci: tier3 plugins must declare an OCI container artifact")
            else:
                _validate_oci(oci, f"{prefix}.artifacts.oci", status, errors)
            if "manifestUrl" in artifacts and artifacts["manifestUrl"] is not None:
                _check_https_url(artifacts["manifestUrl"], f"{prefix}.artifacts.manifestUrl", errors)

    elif expected_species == "template":
        for forbidden_key in ("oci", "binaries", "scripts"):
            if forbidden_key in artifacts or forbidden_key in entry:
                errors.append(f"{prefix}: zero-code template must not declare '{forbidden_key}'")
        req_plugins = entry.get("requiresPlugins")
        if not isinstance(req_plugins, list) or not all(isinstance(p, str) and SLUG_RE.match(p) for p in req_plugins):
            errors.append(f"{prefix}.requiresPlugins: must be a list of valid plugin slugs")
        fdbpkg = artifacts.get("fdbpkg")
        if not isinstance(fdbpkg, dict):
            errors.append(f"{prefix}.artifacts.fdbpkg: tier1 template must declare single cross-platform fdbpkg")
        else:
            _check_https_url(fdbpkg.get("url"), f"{prefix}.artifacts.fdbpkg.url", errors)
            sha = fdbpkg.get("sha256")
            if status == "published":
                if not isinstance(sha, str) or not SHA256_RE.match(sha):
                    errors.append(f"{prefix}.artifacts.fdbpkg.sha256: published template requires 64-hex sha256")
            elif sha is not None and (not isinstance(sha, str) or not SHA256_RE.match(sha)):
                errors.append(f"{prefix}.artifacts.fdbpkg.sha256: must be null (upcoming) or 64-hex sha256")
            max_bytes = fdbpkg.get("maxSizeBytes", MAX_TIER1_BYTES)
            if not isinstance(max_bytes, int) or max_bytes <= 0 or max_bytes > MAX_TIER1_BYTES:
                errors.append(f"{prefix}.artifacts.fdbpkg.maxSizeBytes: must be 1..{MAX_TIER1_BYTES}")

    elif expected_species == "theme":
        for forbidden_key in ("oci", "binaries", "scripts", "js"):
            if forbidden_key in artifacts or forbidden_key in entry:
                errors.append(f"{prefix}: zero-code theme must not declare '{forbidden_key}'")
        if entry.get("scope") not in ALLOWED_THEME_SCOPES:
            errors.append(f"{prefix}.scope: must be one of {sorted(ALLOWED_THEME_SCOPES)}")
        theme_json = artifacts.get("themeJson")
        if not isinstance(theme_json, dict):
            errors.append(f"{prefix}.artifacts.themeJson: tier1 theme must declare themeJson artifact")
        else:
            _check_https_url(theme_json.get("url"), f"{prefix}.artifacts.themeJson.url", errors)
            sha = theme_json.get("sha256")
            if status == "published":
                if not isinstance(sha, str) or not SHA256_RE.match(sha):
                    errors.append(f"{prefix}.artifacts.themeJson.sha256: published theme requires 64-hex sha256")
            elif sha is not None and (not isinstance(sha, str) or not SHA256_RE.match(sha)):
                errors.append(f"{prefix}.artifacts.themeJson.sha256: must be null (upcoming) or 64-hex sha256")

    _scan_strings(entry, prefix, check_code=(expected_species in {"template", "theme"}), errors=errors)
    return errors


def _validate_oci(oci: Any, field: str, status: Any, errors: list[str]) -> None:
    if not isinstance(oci, dict):
        errors.append(f"{field}: must be an object")
        return
    image = oci.get("image")
    if not isinstance(image, str) or not image.strip() or any(ch.isspace() for ch in image):
        errors.append(f"{field}.image: must be a valid container image reference")
    digest = oci.get("digest")
    if status == "published":
        if not isinstance(digest, str) or not OCI_DIGEST_RE.match(digest):
            errors.append(f"{field}.digest: published OCI artifact requires pinned 'sha256:<64-hex>' digest")
    elif digest is not None and (not isinstance(digest, str) or not OCI_DIGEST_RE.match(digest)):
        errors.append(f"{field}.digest: must be null (upcoming) or 'sha256:<64-hex>'")


def load_and_validate_entries(entries_root: Path) -> dict[str, list[dict[str, Any]]]:
    errors: list[str] = []
    seen_slugs: dict[str, str] = {}
    seen_ids: dict[str, str] = {}
    grouped: dict[str, list[dict[str, Any]]] = {"plugins": [], "templates": [], "themes": []}

    for species, dirname in SPECIES_DIRS.items():
        subdir = entries_root / dirname
        if not subdir.is_dir():
            errors.append(f"missing required entries directory: {subdir}")
            continue
        files = sorted(subdir.glob("*.json"))
        for fpath in files:
            rel = str(fpath.relative_to(entries_root.parent))
            try:
                raw = json.loads(fpath.read_text(encoding="utf-8"))
            except Exception as exc:
                errors.append(f"{rel}: invalid JSON: {exc}")
                continue
            entry_errors = validate_entry(raw, species, fpath.stem, rel)
            errors.extend(entry_errors)
            slug = raw.get("slug")
            if isinstance(slug, str):
                if slug in seen_slugs:
                    errors.append(f"{rel}: duplicate slug '{slug}' (already defined in {seen_slugs[slug]})")
                else:
                    seen_slugs[slug] = rel
            entry_id = raw.get("id")
            if isinstance(entry_id, str):
                if entry_id in seen_ids:
                    errors.append(f"{rel}: duplicate id '{entry_id}' (already defined in {seen_ids[entry_id]})")
                else:
                    seen_ids[entry_id] = rel
            grouped[dirname].append(raw)

    # Verify template requiresPlugins references (warn/fail if unknown slug when non-empty)
    known_plugin_slugs = {e["slug"] for e in grouped["plugins"] if isinstance(e.get("slug"), str)}
    for tmpl in grouped["templates"]:
        for dep in tmpl.get("requiresPlugins", []):
            if dep not in known_plugin_slugs:
                errors.append(
                    f"entries/templates/{tmpl.get('slug')}.json: requiresPlugins references unknown plugin slug '{dep}'"
                )

    if errors:
        raise ValidationError(errors)

    for key in grouped:
        grouped[key].sort(key=lambda item: item["slug"])
    return grouped


def _detect_git_revision(repo_root: Path) -> str:
    env_sha = os.environ.get("GITHUB_SHA", "").strip()
    if env_sha:
        return env_sha[:12]
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo_root), "rev-parse", "--short=12", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        if out:
            return out
    except Exception:
        pass
    return "uncommitted"


def _detect_deterministic_timestamp(repo_root: Path) -> str:
    override = os.environ.get("REGISTRY_GENERATED_AT", "").strip()
    if override:
        return override
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo_root), "log", "-1", "--format=%cI"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        if out:
            # Normalize to UTC-like ISO string if +00:00
            return out.replace("+00:00", "Z")
    except Exception:
        pass
    return "1970-01-01T00:00:00Z"


def build_index_document(repo_root: Path) -> dict[str, Any]:
    entries_root = repo_root / "entries"
    grouped = load_and_validate_entries(entries_root)
    canonical_entries = json.dumps(grouped, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    content_sha256 = hashlib.sha256(canonical_entries).hexdigest()

    return {
        "schemaVersion": INDEX_SCHEMA_VERSION,
        "registry": "https://fdbase.com/registry/index.json",
        "repository": "https://github.com/fdbase/registry",
        "sourceRevision": _detect_git_revision(repo_root),
        "generatedAt": _detect_deterministic_timestamp(repo_root),
        "contentSha256": content_sha256,
        "counts": {
            "plugins": len(grouped["plugins"]),
            "templates": len(grouped["templates"]),
            "themes": len(grouped["themes"]),
            "total": len(grouped["plugins"]) + len(grouped["templates"]) + len(grouped["themes"]),
        },
        "plugins": grouped["plugins"],
        "templates": grouped["templates"],
        "themes": grouped["themes"],
    }


def serialize_index(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _normalize_ed25519_key_to_pem(raw_key: str, *, is_private: bool) -> bytes:
    cleaned = raw_key.strip()
    if "-----BEGIN " in cleaned:
        return (cleaned + "\n").encode("utf-8")
    # Support raw 32-byte key encoded as hex or base64
    key_bytes: bytes
    if re.fullmatch(r"[0-9a-fA-F]{64}", cleaned):
        key_bytes = bytes.fromhex(cleaned)
    else:
        key_bytes = base64.b64decode(cleaned)
    if len(key_bytes) == 64 and is_private:
        # Standard NaCl/Go ed25519.PrivateKey is 64 bytes (seed || pub); PKCS#8 takes the 32-byte seed.
        key_bytes = key_bytes[:32]
    if len(key_bytes) != 32:
        raise ValueError(f"Expected PEM or 32-byte raw Ed25519 key, got {len(key_bytes)} bytes")
    der = (ED25519_PKCS8_PREFIX if is_private else ED25519_SPKI_PREFIX) + key_bytes
    label = "PRIVATE KEY" if is_private else "PUBLIC KEY"
    b64 = base64.encodebytes(der).decode("ascii").strip()
    return f"-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n".encode("ascii")


def sign_bytes_ed25519(payload: bytes, private_key_material: str) -> str:
    pem = _normalize_ed25519_key_to_pem(private_key_material, is_private=True)
    with tempfile.TemporaryDirectory() as td:
        key_path = Path(td) / "priv.pem"
        msg_path = Path(td) / "payload.bin"
        sig_path = Path(td) / "payload.sig"
        key_path.write_bytes(pem)
        os.chmod(key_path, 0o600)
        msg_path.write_bytes(payload)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(key_path), "-rawin", "-in", str(msg_path), "-out", str(sig_path)],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        sig_bytes = sig_path.read_bytes()
        if len(sig_bytes) != 64:
            raise RuntimeError(f"unexpected Ed25519 signature length: {len(sig_bytes)}")
        return base64.b64encode(sig_bytes).decode("ascii")


def verify_bytes_ed25519(payload: bytes, signature_b64: str, public_key_material: str) -> bool:
    pem = _normalize_ed25519_key_to_pem(public_key_material, is_private=False)
    try:
        sig_bytes = base64.b64decode(signature_b64.strip(), validate=True)
    except Exception:
        return False
    if len(sig_bytes) != 64:
        return False
    with tempfile.TemporaryDirectory() as td:
        key_path = Path(td) / "pub.pem"
        msg_path = Path(td) / "payload.bin"
        sig_path = Path(td) / "payload.sig"
        key_path.write_bytes(pem)
        msg_path.write_bytes(payload)
        sig_path.write_bytes(sig_bytes)
        res = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(key_path), "-rawin", "-in", str(msg_path), "-sigfile", str(sig_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return res.returncode == 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate and build FDBase signed registry index.json")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--check", action="store_true", help="Validate all entries and verify deterministic serialization")
    parser.add_argument("--out", type=Path, help="Write deterministic index.json to this path")
    parser.add_argument("--sign-out", type=Path, help="Write base64 Ed25519 signature to this path (uses --private-key or REGISTRY_SIGNING_PRIVATE_KEY)")
    parser.add_argument("--private-key", type=Path, help="Path to Ed25519 private key PEM/raw file")
    parser.add_argument("--verify", type=Path, help="Verify an existing index.json payload file")
    parser.add_argument("--signature", type=Path, help="Path to base64 Ed25519 signature file for --verify")
    parser.add_argument("--public-key", type=Path, help="Path to Ed25519 public key PEM/raw file for --verify")
    args = parser.parse_args(argv)

    if args.verify:
        if not args.signature or not args.public_key:
            print("ERROR: --verify requires --signature and --public-key", file=sys.stderr)
            return 2
        ok = verify_bytes_ed25519(
            args.verify.read_bytes(),
            args.signature.read_text(encoding="utf-8"),
            args.public_key.read_text(encoding="utf-8"),
        )
        if not ok:
            print("SIGNATURE VERIFICATION FAILED", file=sys.stderr)
            return 1
        print(f"REGISTRY_SIG_OK: verified {args.verify}")
        return 0

    try:
        doc = build_index_document(args.repo_root)
    except ValidationError as exc:
        print("REGISTRY_VALIDATION_FAILED:", file=sys.stderr)
        for err in exc.errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    payload = serialize_index(doc)

    if args.check:
        # Confirm second build produces byte-identical output
        payload2 = serialize_index(build_index_document(args.repo_root))
        if payload != payload2:
            print("ERROR: non-deterministic index serialization detected", file=sys.stderr)
            return 1
        c = doc["counts"]
        print(
            f"REGISTRY_CHECK_PASS: {c['total']} entries "
            f"({c['plugins']} plugins, {c['templates']} templates, {c['themes']} themes), "
            f"sha256={doc['contentSha256'][:16]}"
        )

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(payload)
        print(f"WROTE_INDEX: {args.out} ({len(payload)} bytes)")

    if args.sign_out:
        key_material = ""
        if args.private_key:
            key_material = args.private_key.read_text(encoding="utf-8")
        else:
            key_material = os.environ.get("REGISTRY_SIGNING_PRIVATE_KEY", "")
        if not key_material.strip():
            print("ERROR: --sign-out requested but neither --private-key nor REGISTRY_SIGNING_PRIVATE_KEY is set", file=sys.stderr)
            return 2
        sig_b64 = sign_bytes_ed25519(payload, key_material)
        args.sign_out.parent.mkdir(parents=True, exist_ok=True)
        args.sign_out.write_text(sig_b64 + "\n", encoding="utf-8")
        print(f"WROTE_SIGNATURE: {args.sign_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
