#!/usr/bin/env python3
"""
license_audit.py - audit delle licenze delle dipendenze Python installate.

Obiettivi:
  1) individuare componenti con licenze che obbligano alla pubblicazione del
     codice sorgente (copyleft forte / di rete);
  2) individuare licenze che limitano l'uso commerciale (non-commercial,
     source-available, restrizioni di campo d'uso).

Uso:
    python license_audit.py --policy policy.json --format markdown -o report.md
    python license_audit.py --policy policy.json --fail-on deny,unknown

Dipendenze: solo standard library (Python >= 3.10).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path

# ---------------------------------------------------------------------------
# 1. Tassonomia delle licenze (SPDX id -> categoria di rischio)
# ---------------------------------------------------------------------------

# Copyleft forte: la distribuzione dell'opera derivata obbliga a rilasciare
# il sorgente dell'intero lavoro combinato sotto la stessa licenza.
STRONG_COPYLEFT = {
    "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
    "AGPL-3.0-only", "AGPL-3.0-or-later",
    "CECILL-2.1", "OSL-3.0", "EUPL-1.1", "EUPL-1.2", "RPL-1.5", "SSPL-1.0",
    "QPL-1.0", "Sleepycat", "GPL-2.0-with-classpath-exception",
}

# Copyleft "di rete": l'obbligo di pubblicazione scatta anche solo offrendo
# il software come servizio remoto, senza distribuire alcun binario.
NETWORK_COPYLEFT = {
    "AGPL-3.0-only", "AGPL-3.0-or-later",
    "OSL-3.0",      # "External Deployment" equiparata alla distribuzione
    "RPL-1.5",      # "Deployment" include l'uso come servizio
    "EUPL-1.2",     # "Distribution or Communication" include il making available
    "SSPL-1.0",     # obbliga a rilasciare l'intero stack di servizio
    "Watcom-1.0",
}

# Copyleft debole / a livello di file o di libreria: l'obbligo di source si
# limita al componente stesso e alle sue modifiche, non all'applicazione.
WEAK_COPYLEFT = {
    "LGPL-2.0-only", "LGPL-2.0-or-later",
    "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
    "MPL-1.1", "MPL-2.0", "MPL-2.0-no-copyleft-exception",
    "EPL-1.0", "EPL-2.0", "CDDL-1.0", "CDDL-1.1", "Artistic-2.0",
    "Ms-RL", "CPL-1.0", "SISSL", "APSL-2.0", "IPL-1.0",
}

# Permissive: attribuzione (e talvolta notice/patent grant), nessun obbligo
# di rilascio del sorgente del lavoro derivato.
PERMISSIVE = {
    "MIT", "MIT-0", "BSD-2-Clause", "BSD-3-Clause", "BSD-3-Clause-Clear",
    "Apache-2.0", "ISC", "Zlib", "PSF-2.0", "Python-2.0", "Python-2.0.1",
    "Unlicense", "CC0-1.0", "0BSD", "BSL-1.0", "WTFPL", "NCSA", "PostgreSQL",
    "HPND", "Apache-1.1", "AFL-3.0", "Ms-PL", "BlueOak-1.0.0",
}

# Non commerciale / campo d'uso limitato / source-available: vietano o
# limitano l'uso in prodotti e servizi commerciali.
NON_COMMERCIAL = {
    "CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "CC-BY-NC-ND-4.0", "CC-BY-NC-3.0",
    "Aladdin", "JSON",  # JSON: clausola "shall be used for Good, not Evil"
    "Commons-Clause", "BUSL-1.1", "Elastic-2.0", "PolyForm-Noncommercial-1.0.0",
    "PolyForm-Small-Business-1.0.0", "SSPL-1.0", "Parity-7.0.0",
    "CC-BY-ND-4.0",  # no opere derivate: blocca il patching/porting
}

CATEGORY_ORDER = [
    ("non_commercial", NON_COMMERCIAL),
    ("network_copyleft", NETWORK_COPYLEFT),
    ("strong_copyleft", STRONG_COPYLEFT),
    ("weak_copyleft", WEAK_COPYLEFT),
    ("permissive", PERMISSIVE),
]

# Alias dei formati legacy (campo License libero / classifier) -> SPDX id.
LEGACY_ALIASES = {
    "apache software license": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "mit license": "MIT",
    "mit": "MIT",
    "bsd license": "BSD-3-Clause",  # ambiguo: richiede verifica manuale
    "bsd": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause",
    "simplified bsd license": "BSD-2-Clause",
    "isc license (iscl)": "ISC",
    "isc": "ISC",
    "python software foundation license": "PSF-2.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "gnu general public license v2 (gplv2)": "GPL-2.0-only",
    "gnu general public license v2 or later (gplv2+)": "GPL-2.0-or-later",
    "gnu general public license v3 (gplv3)": "GPL-3.0-only",
    "gnu general public license v3 or later (gplv3+)": "GPL-3.0-or-later",
    "gnu lesser general public license v2 (lgplv2)": "LGPL-2.0-only",
    "gnu lesser general public license v2 or later (lgplv2+)": "LGPL-2.1-or-later",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0-only",
    "gnu lesser general public license v3 or later (lgplv3+)": "LGPL-3.0-or-later",
    "gnu affero general public license v3": "AGPL-3.0-only",
    "gnu affero general public license v3 or later (agpl3+)": "AGPL-3.0-or-later",
    "eclipse public license 2.0 (epl-2.0)": "EPL-2.0",
    "the unlicense (unlicense)": "Unlicense",
    "zope public license": "ZPL-2.1",
    "public domain": "CC0-1.0",
}

# Licenze "ambigue" che, se rilevate solo via classifier o campo libero,
# vanno sempre marcate per revisione umana.
AMBIGUOUS_HINTS = {"BSD-3-Clause", "GPL-2.0-only", "GPL-3.0-only", "CC0-1.0"}

SPDX_OPERATOR_RE = re.compile(r"\b(AND|OR|WITH)\b")


# ---------------------------------------------------------------------------
# 2. Raccolta e normalizzazione dei metadati
# ---------------------------------------------------------------------------

@dataclass
class Component:
    name: str
    version: str
    license_expression: str = ""
    source: str = "unknown"       # expression | license-field | classifier | file
    spdx_ids: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    verdict: str = "unknown"      # allow | review | deny | unknown
    reasons: list[str] = field(default_factory=list)
    homepage: str = ""
    license_files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        return d


def _normalize(text: str) -> str | None:
    """Mappa una stringa legacy su un identificativo SPDX, se possibile."""
    if not text:
        return None
    t = text.strip().strip(".").strip()
    if not t or t.lower() in {"unknown", "none", "n/a", "other/proprietary license"}:
        return None
    # gia' un id SPDX plausibile?
    all_known = set().union(*(s for _, s in CATEGORY_ORDER))
    if t in all_known:
        return t
    key = t.lower()
    if key in LEGACY_ALIASES:
        return LEGACY_ALIASES[key]
    # classifier completo: "License :: OSI Approved :: MIT License"
    if "::" in t:
        tail = t.split("::")[-1].strip().lower()
        if tail in LEGACY_ALIASES:
            return LEGACY_ALIASES[tail]
    return None


def extract_license(dist: metadata.Distribution) -> tuple[str, str, list[str]]:
    """Ritorna (espressione, fonte, lista di id SPDX riconosciuti)."""
    md = dist.metadata

    # (a) PEP 639 - fonte autoritativa
    expr = md.get("License-Expression")
    if expr:
        ids = [tok for tok in re.split(r"[()\s]+", expr) if tok and not SPDX_OPERATOR_RE.fullmatch(tok)]
        return expr.strip(), "expression", ids

    # (b) classifier "License :: ..."
    classifiers = [c for c in (md.get_all("Classifier") or []) if c.startswith("License ::")]
    mapped = [m for m in (_normalize(c) for c in classifiers) if m]
    if mapped:
        return " AND ".join(sorted(set(mapped))), "classifier", sorted(set(mapped))

    # (c) campo License libero (spesso una sola riga, a volte l'intero testo)
    raw = (md.get("License") or "").strip()
    if raw and len(raw) < 200:
        m = _normalize(raw)
        if m:
            return m, "license-field", [m]
        return raw, "license-field", []
    if raw:
        return "<full license text in metadata>", "license-field", []

    return "", "unknown", []


def collect_license_files(dist: metadata.Distribution) -> list[str]:
    names = []
    for f in dist.files or []:
        base = Path(str(f)).name.upper()
        if base.startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE")):
            names.append(str(f))
    return names


def categorize(spdx_ids: list[str]) -> list[str]:
    cats: list[str] = []
    for sid in spdx_ids:
        for cat, members in CATEGORY_ORDER:
            if sid in members and cat not in cats:
                cats.append(cat)
    return cats


# ---------------------------------------------------------------------------
# 3. Policy engine
# ---------------------------------------------------------------------------

DEFAULT_POLICY = {
    "deny_categories": ["non_commercial", "network_copyleft", "strong_copyleft"],
    "review_categories": ["weak_copyleft"],
    "allow_categories": ["permissive"],
    "deny_licenses": [],
    "allow_licenses": [],
    "exceptions": {},   # {"nome-pacchetto": "motivazione + ticket"}
    "unknown_verdict": "review",
}


def load_policy(path: str | None) -> dict:
    policy = dict(DEFAULT_POLICY)
    if path:
        policy.update(json.loads(Path(path).read_text(encoding="utf-8")))
    return policy


def apply_policy(c: Component, policy: dict) -> None:
    if c.name.lower() in {k.lower() for k in policy.get("exceptions", {})}:
        key = next(k for k in policy["exceptions"] if k.lower() == c.name.lower())
        c.verdict = "allow"
        c.reasons.append(f"eccezione approvata: {policy['exceptions'][key]}")
        return

    if any(sid in policy.get("deny_licenses", []) for sid in c.spdx_ids):
        c.verdict = "deny"
        c.reasons.append("licenza in deny-list esplicita")
        return

    if not c.spdx_ids:
        c.verdict = policy.get("unknown_verdict", "review")
        c.reasons.append("licenza non riconosciuta o assente: verifica manuale del sorgente")
        return

    if any(cat in policy.get("deny_categories", []) for cat in c.categories):
        c.verdict = "deny"
        hit = [cat for cat in c.categories if cat in policy["deny_categories"]]
        c.reasons.append("categoria vietata: " + ", ".join(hit))
        return

    if any(cat in policy.get("review_categories", []) for cat in c.categories):
        c.verdict = "review"
        c.reasons.append("categoria da valutare in base al tipo di linking/distribuzione")
        return

    if c.categories and all(cat in policy.get("allow_categories", []) for cat in c.categories):
        c.verdict = "allow"
        if c.source != "expression":
            c.reasons.append(f"licenza dedotta da '{c.source}' (non PEP 639): affidabilita' ridotta")
        if any(sid in AMBIGUOUS_HINTS for sid in c.spdx_ids) and c.source == "classifier":
            c.verdict = "review"
            c.reasons.append("classifier ambiguo (es. 'BSD License'): confermare la variante esatta")
        return

    c.verdict = policy.get("unknown_verdict", "review")
    c.reasons.append("categoria non mappata dalla policy")


# ---------------------------------------------------------------------------
# 4. Report
# ---------------------------------------------------------------------------

def build_inventory(policy: dict, ignore: set[str]) -> list[Component]:
    seen: dict[str, Component] = {}
    for dist in metadata.distributions():
        name = dist.metadata.get("Name")
        if not name or name.lower() in ignore:
            continue
        key = name.lower()
        if key in seen:
            continue
        expr, source, ids = extract_license(dist)
        c = Component(
            name=name,
            version=dist.metadata.get("Version", "?"),
            license_expression=expr or "UNKNOWN",
            source=source,
            spdx_ids=ids,
            homepage=dist.metadata.get("Home-page") or "",
            license_files=collect_license_files(dist),
        )
        c.categories = categorize(ids)
        apply_policy(c, policy)
        seen[key] = c
    return sorted(seen.values(), key=lambda x: (x.verdict != "deny", x.verdict != "review", x.name.lower()))


def render_markdown(components: list[Component]) -> str:
    counts: dict[str, int] = {}
    for c in components:
        counts[c.verdict] = counts.get(c.verdict, 0) + 1
    lines = ["# Report di license compliance", "",
             f"Componenti analizzati: **{len(components)}**", ""]
    lines.append("| Esito | Componenti |")
    lines.append("|---|---|")
    for v in ("deny", "review", "allow", "unknown"):
        if v in counts:
            lines.append(f"| {v} | {counts[v]} |")
    lines += ["", "## Dettaglio", "",
              "| Pacchetto | Versione | Licenza | Fonte | Categoria | Esito | Note |",
              "|---|---|---|---|---|---|---|"]
    for c in components:
        lines.append(
            f"| {c.name} | {c.version} | `{c.license_expression}` | {c.source} | "
            f"{', '.join(c.categories) or '-'} | **{c.verdict}** | {'; '.join(c.reasons) or '-'} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Audit licenze delle dipendenze Python installate")
    p.add_argument("--policy", help="file JSON di policy")
    p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p.add_argument("-o", "--output", help="file di destinazione (default: stdout)")
    p.add_argument("--fail-on", default="deny",
                   help="esiti che causano exit code 1, separati da virgola (deny,review,unknown)")
    p.add_argument("--ignore", default="pip,setuptools,wheel,pkg-resources",
                   help="pacchetti da escludere (build backend / ambiente)")
    args = p.parse_args(argv)

    policy = load_policy(args.policy)
    ignore = {x.strip().lower() for x in args.ignore.split(",") if x.strip()}
    components = build_inventory(policy, ignore)

    if args.format == "json":
        out = json.dumps([c.to_dict() for c in components], indent=2, ensure_ascii=False)
    else:
        out = render_markdown(components)

    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)

    failing = {x.strip() for x in args.fail_on.split(",") if x.strip()}
    violations = [c for c in components if c.verdict in failing]
    if violations:
        sys.stderr.write(
            f"\n[FAIL] {len(violations)} componenti violano la policy: "
            + ", ".join(f"{c.name}({c.license_expression})" for c in violations[:10]) + "\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())