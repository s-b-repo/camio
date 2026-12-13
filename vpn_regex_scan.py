#!/usr/bin/env python3
"""Scan every inventoried VPN code export with language-specific regex packs.

The rules live in vpn_language_rules.py.  Each export is assigned one language
from its inventory representation (or its file suffix as a fallback), and only
that language's pack is run against it.  Counts are matching lines per export,
not individual matches.
"""

import csv
import subprocess
from collections import OrderedDict, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from vpn_language_rules import CATEGORIES, LANGUAGE_NAMES, RULES


ROOT = Path(__file__).resolve().parent

EXPORTS = OrderedDict(
    (
        ("csharp_file", "C#"),
        ("cil_file", "CIL"),
        ("ghidra_file", "Ghidra"),
        ("rea_rizin_file", "REA Rizin"),
        ("rea_mcp_file", "REA Ghidra"),
    )
)

REPRESENTATION_LANGUAGES = {
    "C#": "csharp",
    "CIL": "cil",
    "Ghidra": "c",
    "REA Rizin": "c",
    "REA Ghidra": "c",
}

SUFFIX_LANGUAGES = {
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
    ".hh": "cpp",
    ".cs": "csharp",
    ".cil": "cil",
    ".il": "cil",
    ".rs": "rust",
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".swift": "swift",
    ".m": "objc",
    ".mm": "objc",
    ".ps1": "powershell",
    ".psm1": "powershell",
    ".sh": "shell",
    ".bash": "shell",
    ".php": "php",
    ".rb": "ruby",
    ".pas": "pascal",
    ".dpr": "pascal",
    ".iss": "pascal",
    ".vb": "vbnet",
    ".asm": "asm",
    ".s": "asm",
    ".lua": "lua",
}


def infer_language(path, representation):
    """Return the rule-pack name for one export path."""
    if representation in REPRESENTATION_LANGUAGES:
        return REPRESENTATION_LANGUAGES[representation]

    name = path[:-3] if path.endswith(".gz") else path
    suffix = Path(name).suffix.lower()
    return SUFFIX_LANGUAGES.get(suffix, "generic")


def load_inventory():
    inventory = {}
    with (ROOT / "decompiled/coverage.csv").open(newline="", encoding="utf-8") as stream:
        for artifact in csv.DictReader(stream):
            for column, representation in EXPORTS.items():
                path = artifact[column]
                if not path:
                    continue
                language = infer_language(path, representation)
                if language not in RULES:
                    raise RuntimeError(f"No rule pack for {language!r} ({path})")
                identity = (artifact["sha256"], artifact["binary_type"], representation, language)
                if inventory.setdefault(path, identity) != identity:
                    raise RuntimeError(f"Conflicting inventory records for {path}")

    on_disk = {path.relative_to(ROOT).as_posix() for path in (ROOT / "decompiled").rglob("*.gz")}
    missing = set(inventory) - on_disk
    unexpected = on_disk - set(inventory)
    if missing or unexpected:
        raise RuntimeError(f"Export inventory mismatch. Missing {sorted(missing)}. Unexpected {sorted(unexpected)}.")
    return inventory


def scan_rule(pattern, paths):
    result = subprocess.run(
        ["rg", "--no-config", "--text", "--search-zip", "--count", "--include-zero",
         "--with-filename", "--color", "never", "--threads", "1", "-e", pattern, "--", *paths],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if result.returncode not in (0, 1) or result.stderr:
        raise RuntimeError(f"ripgrep failed with status {result.returncode}: {result.stderr.strip()}")
    counts = {}
    for line in result.stdout.splitlines():
        path, count = line.rsplit(":", 1)
        counts[path] = int(count)
    if set(counts) != set(paths) or len(counts) != len(result.stdout.splitlines()):
        raise RuntimeError(f"Incomplete or duplicate results for {pattern}")
    return counts


def main():
    inventory = load_inventory()
    paths = sorted(inventory)

    groups = defaultdict(list)
    for path in paths:
        groups[inventory[path][3]].append(path)

    results = {}
    with ThreadPoolExecutor(max_workers=8) as workers:
        pending = {}
        for language in sorted(groups):
            for category, pattern in RULES[language].items():
                pending[(language, category)] = workers.submit(scan_rule, pattern, groups[language])
        for key, future in pending.items():
            results[key] = future.result()

    rule_columns = [
        (language, category)
        for language in LANGUAGE_NAMES
        if language in groups
        for category in RULES[language]
    ]
    header = [
        "export_path", "artifact_sha256", "binary_type", "representation",
        "language", "total_matches",
        *(f"{language}.{category}" for language, category in rule_columns),
    ]

    with (ROOT / "vpn-regex-scan.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(header)
        for path in paths:
            sha256, binary_type, representation, language = inventory[path]
            counts = [
                results[(language, category)][path]
                for category in RULES[language]
            ]
            row = [path, sha256, binary_type, representation, language, sum(counts)]
            row.extend(
                results[(language, category)][path] if column_language == language else ""
                for column_language, category in rule_columns
            )
            writer.writerow(row)

    with (ROOT / "vpn-regex-summary.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow([
            "language", "language_name", "category", "exports_with_match", "total_line_matches",
        ])
        for language in LANGUAGE_NAMES:
            if language not in groups:
                continue
            for category in RULES[language]:
                counts = results[(language, category)]
                writer.writerow([
                    language,
                    LANGUAGE_NAMES[language],
                    category,
                    sum(1 for count in counts.values() if count),
                    sum(counts.values()),
                ])

    applicable_rules = sum(len(RULES[language]) for language in groups)
    print(
        f"Scanned {len(paths)} exports across {len(groups)} languages "
        f"with {applicable_rules} applicable language-specific regex families."
    )


if __name__ == "__main__":
    main()
