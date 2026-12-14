"""Software Bill of Materials (SBOM) generator for Somyk Core (pure Python stdlib).

Supports CycloneDX 1.5 JSON and SPDX 2.3 JSON without external dependencies.
By default, emits the zero-dependency ``somyk-core`` runtime bill of materials
(package metadata, Python runtime platform, and SHA-256 digests of every ``somyk/*.py``
source file). Pass ``include_env=True`` to also inventory third-party packages
installed in the active Python environment.
"""
from __future__ import annotations

import hashlib
import importlib.metadata as importlib_metadata
import json
import platform
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CYCLONEDX_SPEC_VERSION = "1.5"
SPDX_VERSION = "SPDX-2.3"
PACKAGE_NAME = "somyk-core"
REPO_URL = "https://github.com/ghaoblan/somyk"
SUPPLIER_NAME = "ghaoblan"
LICENSE_ID = "Apache-2.0"
COPYRIGHT_TEXT = "Copyright 2026 ghaoblan / Somyk Contributors"

_SPDX_ID_SAFE_RE = re.compile(r"[^A-Za-z0-9.-]+")
_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _package_version() -> str:
    import somyk

    return somyk.__version__


def _normalize_name(name: str) -> str:
    """Apply PEP 503 package name normalization."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _spdx_id(raw: str) -> str:
    """Sanitize a string into an SPDXRef-compatible identifier suffix."""
    cleaned = _SPDX_ID_SAFE_RE.sub("-", raw).strip("-")
    return cleaned or "item"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _collect_source_files() -> tuple[list[dict[str, str]], str]:
    """Collect sorted ``somyk/*.py`` source modules with SHA-256 digests."""
    pkg_dir = Path(__file__).resolve().parent
    files: list[dict[str, str]] = []
    for path in sorted(pkg_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        rel = f"{pkg_dir.name}/{path.relative_to(pkg_dir).as_posix()}"
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        files.append({"path": rel, "sha256": digest})
    files.sort(key=lambda item: item["path"])
    manifest = "\n".join(f"{item['path']}:{item['sha256']}" for item in files)
    package_sha256 = hashlib.sha256(manifest.encode("utf-8")).hexdigest()
    return files, package_sha256


def _extract_license(meta: importlib_metadata.PackageMetadata) -> str | None:
    expr = meta.get("License-Expression")
    if expr and expr.strip() and expr.strip().upper() != "UNKNOWN":
        return expr.strip()
    lic = meta.get("License")
    if lic:
        stripped = lic.strip()
        if stripped and "\n" not in stripped and len(stripped) <= 80 and stripped.upper() != "UNKNOWN":
            return stripped
    return None


def _parse_direct_requires(requires: list[str] | None) -> list[str]:
    if not requires:
        return []
    deps: set[str] = set()
    for req in requires:
        if "extra ==" in req or "extra==" in req:
            continue
        match = _REQ_NAME_RE.match(req)
        if match:
            deps.add(_normalize_name(match.group(1)))
    return sorted(deps)


def _collect_env_packages() -> list[dict[str, Any]]:
    """Inventory installed Python distributions excluding ``somyk-core``."""
    raw_items: list[dict[str, Any]] = []
    for dist in importlib_metadata.distributions():
        try:
            meta = dist.metadata
            raw_name = meta.get("Name")
        except Exception:
            continue
        if not raw_name:
            continue
        norm_name = _normalize_name(raw_name)
        if norm_name == PACKAGE_NAME:
            continue
        version = str(dist.version or "0.0.0")
        raw_items.append(
            {
                "name": raw_name,
                "norm_name": norm_name,
                "version": version,
                "purl": f"pkg:pypi/{norm_name}@{version}",
                "license": _extract_license(meta),
                "requires": _parse_direct_requires(dist.requires),
            }
        )

    raw_items.sort(key=lambda item: (item["norm_name"], item["version"]))
    deduped: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw_items:
        norm = item["norm_name"]
        if norm in seen:
            continue
        seen.add(norm)
        deduped.append(item)
    return deduped


def build_cyclonedx_sbom(
    *,
    include_env: bool = False,
    deterministic: bool = False,
    timestamp_utc: str | None = None,
) -> dict[str, Any]:
    """Build a CycloneDX 1.5 JSON SBOM dictionary for ``somyk-core``."""
    version = _package_version()
    scope = "environment" if include_env else "runtime"
    source_files, package_sha256 = _collect_source_files()
    env_pkgs = _collect_env_packages() if include_env else []

    root_purl = f"pkg:pypi/{PACKAGE_NAME}@{version}"
    py_ver = platform.python_version()
    py_ref = f"pkg:generic/python@{py_ver}"

    root_component: dict[str, Any] = {
        "type": "library",
        "bom-ref": root_purl,
        "name": PACKAGE_NAME,
        "version": version,
        "purl": root_purl,
        "licenses": [{"license": {"id": LICENSE_ID}}],
        "supplier": {"name": SUPPLIER_NAME},
        "hashes": [{"alg": "SHA-256", "content": package_sha256}],
        "externalReferences": [{"type": "vcs", "url": REPO_URL}],
        "properties": [
            {"name": "somyk:scope", "value": scope},
            {"name": "somyk:runtime_third_party_dependencies", "value": "0"},
            {"name": "somyk:python_requires", "value": ">=3.10"},
            {"name": "somyk:source_file_count", "value": str(len(source_files))},
            {
                "name": "somyk:disclaimer",
                "value": "Engineering test artifact; not an FDA 524B compliance determination.",
            },
        ],
    }

    py_props: list[dict[str, str]] = [
        {"name": "python:implementation", "value": platform.python_implementation()},
    ]
    if not deterministic:
        py_props.append({"name": "os:platform", "value": platform.platform()})

    components: list[dict[str, Any]] = [
        {
            "type": "platform",
            "bom-ref": py_ref,
            "name": "python",
            "version": py_ver,
            "purl": py_ref,
            "licenses": [{"license": {"id": "PSF-2.0"}}],
            "properties": py_props,
        }
    ]

    for src in source_files:
        components.append(
            {
                "type": "file",
                "bom-ref": f"file:{src['path']}",
                "name": src["path"],
                "hashes": [{"alg": "SHA-256", "content": src["sha256"]}],
            }
        )

    env_ref_by_norm: dict[str, str] = {}
    for pkg in env_pkgs:
        purl = str(pkg["purl"])
        env_ref_by_norm[str(pkg["norm_name"])] = purl
        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": purl,
            "name": pkg["name"],
            "version": pkg["version"],
            "purl": purl,
        }
        if pkg["license"]:
            comp["licenses"] = [{"license": {"name": pkg["license"]}}]
        components.append(comp)

    dependencies: list[dict[str, Any]] = [
        {
            "ref": root_purl,
            "dependsOn": [py_ref, *(str(pkg["purl"]) for pkg in env_pkgs)],
        },
        {"ref": py_ref, "dependsOn": []},
    ]
    for pkg in env_pkgs:
        pkg_deps = [
            env_ref_by_norm[dep]
            for dep in pkg["requires"]
            if dep in env_ref_by_norm and dep != pkg["norm_name"]
        ]
        dependencies.append({"ref": str(pkg["purl"]), "dependsOn": sorted(pkg_deps)})

    if deterministic:
        seed_str = f"{REPO_URL}/sbom/cdx/{version}/{scope}/{package_sha256}"
        serial = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, seed_str)}"
    else:
        serial = f"urn:uuid:{uuid.uuid4()}"

    metadata: dict[str, Any] = {
        "tools": {
            "components": [
                {
                    "type": "application",
                    "name": PACKAGE_NAME,
                    "version": version,
                    "purl": root_purl,
                }
            ]
        },
        "component": root_component,
    }
    if timestamp_utc is not None:
        metadata["timestamp"] = timestamp_utc
    elif not deterministic:
        metadata["timestamp"] = _utc_now_iso()

    return {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "serialNumber": serial,
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": dependencies,
    }


def build_spdx_sbom(
    *,
    include_env: bool = False,
    deterministic: bool = False,
    timestamp_utc: str | None = None,
) -> dict[str, Any]:
    """Build an SPDX 2.3 JSON SBOM dictionary for ``somyk-core``."""
    version = _package_version()
    scope = "environment" if include_env else "runtime"
    source_files, package_sha256 = _collect_source_files()
    env_pkgs = _collect_env_packages() if include_env else []

    root_purl = f"pkg:pypi/{PACKAGE_NAME}@{version}"
    root_spdx_id = "SPDXRef-Package-somyk-core"
    py_ver = platform.python_version()
    py_purl = f"pkg:generic/python@{py_ver}"
    py_spdx_id = "SPDXRef-Package-python"

    created = (
        timestamp_utc
        if timestamp_utc is not None
        else ("1970-01-01T00:00:00Z" if deterministic else _utc_now_iso())
    )

    packages: list[dict[str, Any]] = [
        {
            "SPDXID": root_spdx_id,
            "name": PACKAGE_NAME,
            "versionInfo": version,
            "downloadLocation": REPO_URL,
            "filesAnalyzed": False,
            "licenseConcluded": LICENSE_ID,
            "licenseDeclared": LICENSE_ID,
            "copyrightText": COPYRIGHT_TEXT,
            "supplier": f"Person: {SUPPLIER_NAME}",
            "checksums": [{"algorithm": "SHA256", "checksumValue": package_sha256}],
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": root_purl,
                }
            ],
            "comment": "Zero third-party runtime dependencies; engineering test artifact.",
        },
        {
            "SPDXID": py_spdx_id,
            "name": "python",
            "versionInfo": py_ver,
            "downloadLocation": f"https://www.python.org/downloads/release/python-{py_ver.replace('.', '')}/",
            "filesAnalyzed": False,
            "licenseConcluded": "PSF-2.0",
            "licenseDeclared": "PSF-2.0",
            "copyrightText": "NOASSERTION",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": py_purl,
                }
            ],
        },
    ]

    env_id_by_norm: dict[str, str] = {}
    for pkg in env_pkgs:
        spdx_pkg_id = f"SPDXRef-Package-{_spdx_id(str(pkg['norm_name']))}"
        env_id_by_norm[str(pkg["norm_name"])] = spdx_pkg_id
        packages.append(
            {
                "SPDXID": spdx_pkg_id,
                "name": pkg["name"],
                "versionInfo": pkg["version"],
                "downloadLocation": f"https://pypi.org/project/{pkg['norm_name']}/{pkg['version']}/",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": pkg["purl"],
                    }
                ],
            }
        )

    files: list[dict[str, Any]] = []
    relationships: list[dict[str, str]] = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": root_spdx_id,
        },
        {
            "spdxElementId": root_spdx_id,
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": py_spdx_id,
        },
    ]

    for src in source_files:
        file_spdx_id = f"SPDXRef-File-{_spdx_id(src['path'])}"
        files.append(
            {
                "SPDXID": file_spdx_id,
                "fileName": src["path"],
                "checksums": [{"algorithm": "SHA256", "checksumValue": src["sha256"]}],
                "licenseConcluded": LICENSE_ID,
                "licenseInfoInFiles": [LICENSE_ID],
                "copyrightText": COPYRIGHT_TEXT,
            }
        )
        relationships.append(
            {
                "spdxElementId": root_spdx_id,
                "relationshipType": "CONTAINS",
                "relatedSpdxElement": file_spdx_id,
            }
        )

    for pkg in env_pkgs:
        spdx_pkg_id = env_id_by_norm[str(pkg["norm_name"])]
        relationships.append(
            {
                "spdxElementId": root_spdx_id,
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": spdx_pkg_id,
            }
        )
        for dep in pkg["requires"]:
            if dep in env_id_by_norm and dep != pkg["norm_name"]:
                relationships.append(
                    {
                        "spdxElementId": spdx_pkg_id,
                        "relationshipType": "DEPENDS_ON",
                        "relatedSpdxElement": env_id_by_norm[dep],
                    }
                )

    return {
        "spdxVersion": SPDX_VERSION,
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{PACKAGE_NAME}-{version}",
        "documentNamespace": f"{REPO_URL}/spdx/{PACKAGE_NAME}-{version}-{scope}-{package_sha256[:16]}",
        "creationInfo": {
            "created": created,
            "creators": [f"Tool: {PACKAGE_NAME}-{version}", f"Person: {SUPPLIER_NAME}"],
        },
        "documentDescribes": [root_spdx_id],
        "packages": packages,
        "files": files,
        "relationships": relationships,
    }


def serialize_sbom(sbom: dict[str, Any]) -> str:
    """Serialize an SBOM mapping into canonical indented JSON text."""
    return json.dumps(sbom, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def write_sbom(sbom: dict[str, Any], output_path: str | Path) -> tuple[Path, str]:
    """Write an SBOM JSON document to ``output_path`` and return ``(path, sha256)``."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    text = serialize_sbom(sbom)
    out.write_text(text, encoding="utf-8")
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return out, digest
