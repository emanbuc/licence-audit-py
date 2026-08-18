# licence-audit-py

**Analisi delle licenze di un progetto Python per scopi di compliance** ·
*Python project license compliance auditing*

[🇮🇹 Italiano](#-italiano) · [🇬🇧 English](#-english) · [📖 Guida completa / Full guide](guida_license_compliance_python.md)

---

## 🇮🇹 Italiano

### Descrizione del progetto

`licence-audit-py` è uno strumento a riga di comando che analizza le licenze di tutte le
dipendenze Python installate in un ambiente virtuale e produce un report di compliance
verificabile contro una **policy machine-readable**.

Risponde a due domande operative che ricorrono in ogni audit di license compliance:

1. **Esistono componenti che obbligano a pubblicare il codice sorgente?**
   (copyleft forte come GPL, copyleft di rete come AGPL/SSPL/EUPL, copyleft debole come LGPL/MPL)
2. **Esistono componenti che limitano l'uso commerciale?**
   (licenze non-commercial, source-available, con restrizioni di campo d'uso — BUSL, Elastic, Commons Clause, CC-BY-NC…)

Il repository contiene:

| File | Contenuto |
|---|---|
| [`license_audit.py`](license_audit.py) | lo script di audit — **solo standard library**, Python ≥ 3.10 |
| [`policy.json`](policy.json) | policy di esempio: categorie consentite, vietate, da revisionare, eccezioni approvate |
| [`guida_license_compliance_python.md`](guida_license_compliance_python.md) | la guida operativa completa (metodologia, tassonomia, matrice decisionale, CI/CD, remediation) |

### Come funziona

- **Risoluzione della licenza per priorità decrescente di affidabilità:**
  `License-Expression` (PEP 639) → classifier `License :: ...` → campo `License` libero → file di licenza.
- **Normalizzazione SPDX:** i formati legacy (`"Apache Software License"`, `"BSD License"`, classifier completi)
  vengono mappati sugli identificativi SPDX canonici.
- **Classificazione in categorie di rischio:** `non_commercial`, `network_copyleft`, `strong_copyleft`,
  `weak_copyleft`, `permissive`.
- **Applicazione della policy:** ogni componente riceve un esito `allow` / `review` / `deny` / `unknown`,
  con la motivazione e il livello di confidenza (una licenza dedotta da classifier è meno affidabile
  di una dichiarata via PEP 639; i classifier ambigui come `BSD License` vengono marcati per revisione umana).
- **Eccezioni tracciate:** deroghe approvate con motivazione e riferimento al ticket legale.
- **Exit code per la CI:** `--fail-on` fa fallire la pipeline sugli esiti indesiderati.

### Guida rapida

**1. Ricostruire l'ambiente di produzione** (l'audit deve vedere *solo* le dipendenze che finiscono nel prodotto):

```bash
python -m venv .audit
.audit/bin/pip install -r requirements.lock     # oppure: uv pip install --python .audit/bin/python -r requirements.lock
```

**2. Eseguire l'audit** con l'interprete dell'ambiente da analizzare:

```bash
.audit/bin/python license_audit.py --policy policy.json --format markdown -o license-report.md
```

**3. Leggere il report** — riepilogo per esito, poi il dettaglio componente per componente:

```markdown
| Pacchetto | Versione | Licenza | Fonte | Categoria | Esito | Note |
|---|---|---|---|---|---|---|
| some-lib | 2.1.0 | `AGPL-3.0-only` | expression | network_copyleft, strong_copyleft | **deny** | categoria vietata: network_copyleft |
```

**4. Usarlo come gate in CI/CD** — exit code 1 se ci sono violazioni:

```bash
python license_audit.py --policy policy.json --fail-on deny,unknown
```

#### Opzioni della CLI

| Opzione | Descrizione | Default |
|---|---|---|
| `--policy FILE` | file JSON di policy | policy predefinita interna |
| `--format {markdown,json}` | formato del report | `markdown` |
| `-o, --output FILE` | file di destinazione | stdout |
| `--fail-on ESITI` | esiti che causano exit code 1 (`deny,review,unknown`) | `deny` |
| `--ignore PACCHETTI` | pacchetti da escludere (build backend / ambiente) | `pip,setuptools,wheel,pkg-resources` |

#### Personalizzare la policy

`policy.json` definisce cosa è accettabile **nel vostro contesto di distribuzione**: lo stesso componente
può essere innocuo per un uso interno e inutilizzabile in SaaS.

```json
{
  "deny_categories": ["non_commercial", "network_copyleft", "strong_copyleft"],
  "review_categories": ["weak_copyleft"],
  "allow_categories": ["permissive"],
  "deny_licenses": ["SSPL-1.0", "BUSL-1.1", "Elastic-2.0", "Commons-Clause"],
  "exceptions": {"chardet": "uso come libreria dinamica non modificata - ticket LEGAL-142"},
  "unknown_verdict": "review"
}
```

### 📖 Guida completa

La metodologia completa — perimetro dell'analisi, dove vivono i dati di licenza in un progetto Python,
la pipeline in sette fasi, la toolchain di riferimento, le trappole ricorrenti e i falsi positivi,
la tassonomia operativa delle licenze, la matrice decisionale per contesto di distribuzione,
il gate in CI/CD, le strategie di remediation e gli obblighi documentali (SBOM, NOTICE, Cyber Resilience Act) —
è documentata in:

**➡️ [guida_license_compliance_python.md](guida_license_compliance_python.md)**

> **Disclaimer.** Questo progetto descrive un processo tecnico e ingegneristico. Non è consulenza legale.
> La classificazione automatica delle licenze produce *indizi*, non pareri: le decisioni finali su casi
> dubbi, licenze non standard e strategie di remediation vanno validate dall'ufficio legale o da un
> consulente specializzato in proprietà intellettuale.

---

## 🇬🇧 English

### Project description

`licence-audit-py` is a command-line tool that analyses the licences of every Python dependency
installed in a virtual environment and produces a compliance report checked against a
**machine-readable policy**.

It answers the two operational questions that come up in every license compliance audit:

1. **Are there components that force us to publish our source code?**
   (strong copyleft such as GPL, network copyleft such as AGPL/SSPL/EUPL, weak copyleft such as LGPL/MPL)
2. **Are there components that restrict commercial use?**
   (non-commercial, source-available or field-of-use restricted licences — BUSL, Elastic, Commons Clause, CC-BY-NC…)

The repository contains:

| File | Content |
|---|---|
| [`license_audit.py`](license_audit.py) | the audit script — **standard library only**, Python ≥ 3.10 |
| [`policy.json`](policy.json) | sample policy: allowed, denied and review categories, approved exceptions |
| [`guida_license_compliance_python.md`](guida_license_compliance_python.md) | the complete operational guide, in Italian (methodology, taxonomy, decision matrix, CI/CD, remediation) |

### How it works

- **Licence resolution in decreasing order of reliability:**
  `License-Expression` (PEP 639) → `License :: ...` classifiers → free-form `License` field → licence files.
- **SPDX normalisation:** legacy formats (`"Apache Software License"`, `"BSD License"`, full classifiers)
  are mapped onto canonical SPDX identifiers.
- **Risk categorisation:** `non_commercial`, `network_copyleft`, `strong_copyleft`, `weak_copyleft`, `permissive`.
- **Policy evaluation:** every component gets an `allow` / `review` / `deny` / `unknown` verdict, together
  with the rationale and a confidence signal (a licence inferred from a classifier is less reliable than one
  declared via PEP 639; ambiguous classifiers such as `BSD License` are flagged for human review).
- **Tracked exceptions:** approved waivers with justification and legal ticket reference.
- **CI-friendly exit code:** `--fail-on` fails the pipeline on unwanted verdicts.

### Quick start

**1. Rebuild the production environment** (the audit must see *only* the dependencies that ship with the product):

```bash
python -m venv .audit
.audit/bin/pip install -r requirements.lock     # or: uv pip install --python .audit/bin/python -r requirements.lock
```

**2. Run the audit** using the interpreter of the environment under analysis:

```bash
.audit/bin/python license_audit.py --policy policy.json --format markdown -o license-report.md
```

**3. Read the report** — a summary by verdict, then a component-by-component breakdown:

```markdown
| Package | Version | Licence | Source | Category | Verdict | Notes |
|---|---|---|---|---|---|---|
| some-lib | 2.1.0 | `AGPL-3.0-only` | expression | network_copyleft, strong_copyleft | **deny** | forbidden category |
```

**4. Use it as a CI/CD gate** — exit code 1 when violations are found:

```bash
python license_audit.py --policy policy.json --fail-on deny,unknown
```

#### CLI options

| Option | Description | Default |
|---|---|---|
| `--policy FILE` | JSON policy file | built-in default policy |
| `--format {markdown,json}` | report format | `markdown` |
| `-o, --output FILE` | output file | stdout |
| `--fail-on VERDICTS` | verdicts causing exit code 1 (`deny,review,unknown`) | `deny` |
| `--ignore PACKAGES` | packages to exclude (build backend / environment) | `pip,setuptools,wheel,pkg-resources` |

#### Customising the policy

`policy.json` defines what is acceptable **in your distribution context**: the very same component can be
harmless for internal use and unusable in a SaaS product.

```json
{
  "deny_categories": ["non_commercial", "network_copyleft", "strong_copyleft"],
  "review_categories": ["weak_copyleft"],
  "allow_categories": ["permissive"],
  "deny_licenses": ["SSPL-1.0", "BUSL-1.1", "Elastic-2.0", "Commons-Clause"],
  "exceptions": {"chardet": "unmodified dynamic library use - ticket LEGAL-142"},
  "unknown_verdict": "review"
}
```

### 📖 Full guide

The complete methodology — audit scope, where licence data lives in a Python project, the seven-phase
pipeline, the reference toolchain, recurring pitfalls and false positives, the operational licence taxonomy,
the decision matrix per distribution context, the CI/CD gate, remediation strategies and documentation
obligations (SBOM, NOTICE, EU Cyber Resilience Act) — is documented (in Italian) in:

**➡️ [guida_license_compliance_python.md](guida_license_compliance_python.md)**

> **Disclaimer.** This project describes a technical and engineering process. It is not legal advice.
> Automated licence classification produces *indications*, not opinions: final decisions on doubtful cases,
> non-standard licences and remediation strategies must be validated by your legal department or by an
> intellectual property specialist.

---

## Licenza / Licence

Distribuito secondo i termini della **GNU General Public License v3.0** — vedi [LICENSE](LICENSE).
Distributed under the terms of the **GNU General Public License v3.0** — see [LICENSE](LICENSE).
