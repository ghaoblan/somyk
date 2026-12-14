"""Tests for pure-stdlib SBOM export (CycloneDX 1.5, SPDX 2.3), CLI, and Docker hygiene."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import somyk
from somyk.sbom import (
    CYCLONEDX_SPEC_VERSION,
    SPDX_VERSION,
    build_cyclonedx_sbom,
    build_spdx_sbom,
    serialize_sbom,
    write_sbom,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "cli.py"


def test_cyclonedx_sbom_structure_and_ntia_fields() -> None:
    doc = build_cyclonedx_sbom()
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == CYCLONEDX_SPEC_VERSION
    assert str(doc["serialNumber"]).startswith("urn:uuid:")
    assert doc["version"] == 1

    meta = doc["metadata"]
    assert "timestamp" in meta
    root = meta["component"]
    assert root["name"] == "somyk-core"
    assert root["version"] == somyk.__version__
    assert root["purl"] == f"pkg:pypi/somyk-core@{somyk.__version__}"
    assert root["licenses"] == [{"license": {"id": "Apache-2.0"}}]
    assert root["supplier"] == {"name": "ghaoblan"}
    assert len(root["hashes"]) == 1 and root["hashes"][0]["alg"] == "SHA-256"
    assert len(root["hashes"][0]["content"]) == 64

    comps = doc["components"]
    platforms = [c for c in comps if c["type"] == "platform"]
    files = [c for c in comps if c["type"] == "file"]
    libs = [c for c in comps if c["type"] == "library"]
    assert len(platforms) == 1 and platforms[0]["name"] == "python"
    assert len(files) >= 10
    assert any(f["name"] == "somyk/sbom.py" for f in files)
    assert libs == []

    deps = {d["ref"]: d["dependsOn"] for d in doc["dependencies"]}
    assert root["bom-ref"] in deps
    assert platforms[0]["bom-ref"] in deps[root["bom-ref"]]


def test_spdx_sbom_structure() -> None:
    doc = build_spdx_sbom()
    assert doc["spdxVersion"] == SPDX_VERSION
    assert doc["dataLicense"] == "CC0-1.0"
    assert doc["SPDXID"] == "SPDXRef-DOCUMENT"
    assert doc["documentDescribes"] == ["SPDXRef-Package-somyk-core"]
    assert doc["creationInfo"]["created"].endswith("Z")
    assert any("somyk-core" in c for c in doc["creationInfo"]["creators"])

    pkgs = {p["SPDXID"]: p for p in doc["packages"]}
    assert "SPDXRef-Package-somyk-core" in pkgs
    assert "SPDXRef-Package-python" in pkgs
    root = pkgs["SPDXRef-Package-somyk-core"]
    assert root["versionInfo"] == somyk.__version__
    assert root["licenseConcluded"] == "Apache-2.0"

    files = doc["files"]
    assert any(f["fileName"] == "somyk/guard.py" for f in files)
    rels = {(r["spdxElementId"], r["relationshipType"], r["relatedSpdxElement"]) for r in doc["relationships"]}
    assert ("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-Package-somyk-core") in rels
    assert ("SPDXRef-Package-somyk-core", "DEPENDS_ON", "SPDXRef-Package-python") in rels


def test_sbom_deterministic_output() -> None:
    cdx_a = serialize_sbom(build_cyclonedx_sbom(deterministic=True))
    cdx_b = serialize_sbom(build_cyclonedx_sbom(deterministic=True))
    assert cdx_a == cdx_b
    assert "timestamp" not in json.loads(cdx_a)["metadata"]

    spdx_a = serialize_sbom(build_spdx_sbom(deterministic=True))
    spdx_b = serialize_sbom(build_spdx_sbom(deterministic=True))
    assert spdx_a == spdx_b
    assert json.loads(spdx_a)["creationInfo"]["created"] == "1970-01-01T00:00:00Z"


def test_sbom_include_env_lists_third_party_without_root_duplicate() -> None:
    cdx = build_cyclonedx_sbom(include_env=True, deterministic=True)
    libs = [c for c in cdx["components"] if c["type"] == "library"]
    lib_names = {c["name"].lower() for c in libs}
    assert "pytest" in lib_names
    assert "somyk-core" not in lib_names

    spdx = build_spdx_sbom(include_env=True, deterministic=True)
    pkg_ids = [p["SPDXID"] for p in spdx["packages"]]
    assert pkg_ids.count("SPDXRef-Package-somyk-core") == 1
    assert "SPDXRef-Package-pytest" in pkg_ids


def test_cli_sbom_file_and_stdout_roundtrip(tmp_path: Path) -> None:
    out_cdx = tmp_path / "sbom.cdx.json"
    proc_file = subprocess.run(
        [
            sys.executable,
            str(CLI_PATH),
            "sbom",
            "--format",
            "cyclonedx",
            "--deterministic",
            "--output",
            str(out_cdx),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_file.returncode == 0, proc_file.stderr
    assert out_cdx.is_file()
    loaded = json.loads(out_cdx.read_text(encoding="utf-8"))
    assert loaded["bomFormat"] == "CycloneDX"
    assert loaded["metadata"]["component"]["version"] == somyk.__version__

    proc_stdout = subprocess.run(
        [
            sys.executable,
            str(CLI_PATH),
            "sbom",
            "--format",
            "spdx",
            "--deterministic",
            "--output",
            "-",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_stdout.returncode == 0, proc_stdout.stderr
    spdx_doc = json.loads(proc_stdout.stdout)
    assert spdx_doc["spdxVersion"] == SPDX_VERSION

    written_path, digest = write_sbom(spdx_doc, tmp_path / "written.spdx.json")
    assert written_path.is_file() and len(digest) == 64


def test_dockerfile_and_dockerignore_hygiene() -> None:
    dockerfile = REPO_ROOT / "Dockerfile"
    dockerignore = REPO_ROOT / ".dockerignore"
    assert dockerfile.is_file()
    assert dockerignore.is_file()

    df_text = dockerfile.read_text(encoding="utf-8")
    assert "AS builder" in df_text
    assert "USER somyk" in df_text
    assert 'ENTRYPOINT ["somyk"]' in df_text

    di_lines = {line.strip() for line in dockerignore.read_text(encoding="utf-8").splitlines() if line.strip()}
    assert "benchmarks/data/" in di_lines
    assert ".git/" in di_lines or ".git" in di_lines
