# Analisi delle licenze di un progetto Python per scopi di compliance

**Guida operativa** — Parte I: metodologia generale. Parte II: caso specifico (copyleft con obbligo di pubblicazione del sorgente e licenze che limitano l'uso commerciale).

> **Disclaimer.** Questo documento descrive un processo tecnico e ingegneristico. Non è consulenza legale. La classificazione automatica delle licenze produce *indizi*, non pareri: le decisioni finali su casi dubbi, su licenze non standard e sulle strategie di remediation vanno validate dall'ufficio legale o da un consulente specializzato in proprietà intellettuale.

---

## Indice

**Parte I — Metodologia generale**

1. [Perché serve e cosa si deve produrre](#1-perché-serve-e-cosa-si-deve-produrre)
2. [Concetti fondamentali](#2-concetti-fondamentali)
3. [Definire il perimetro dell'analisi](#3-definire-il-perimetro-dellanalisi)
4. [Dove vivono i dati di licenza in un progetto Python](#4-dove-vivono-i-dati-di-licenza-in-un-progetto-python)
5. [La pipeline in sette fasi](#5-la-pipeline-in-sette-fasi)
6. [Toolchain di riferimento](#6-toolchain-di-riferimento)
7. [Trappole ricorrenti e falsi positivi](#7-trappole-ricorrenti-e-falsi-positivi)
8. [Artefatti, conservazione e obblighi normativi](#8-artefatti-conservazione-e-obblighi-normativi)

**Parte II — Caso specifico: obbligo di source disclosure e limitazioni all'uso commerciale**

9. [Riformulare le due domande in criteri verificabili](#9-riformulare-le-due-domande-in-criteri-verificabili)
10. [Tassonomia operativa delle licenze](#10-tassonomia-operativa-delle-licenze)
11. [Matrice decisionale per contesto di distribuzione](#11-matrice-decisionale-per-contesto-di-distribuzione)
12. [Policy machine-readable](#12-policy-machine-readable)
13. [Procedura operativa passo-passo](#13-procedura-operativa-passo-passo)
14. [Script di audit completo](#14-script-di-audit-completo)
15. [Gate automatico in CI/CD](#15-gate-automatico-in-cicd)
16. [Gestione delle eccezioni e dei falsi positivi](#16-gestione-delle-eccezioni-e-dei-falsi-positivi)
17. [Strategie di remediation](#17-strategie-di-remediation)
18. [Checklist finale](#18-checklist-finale)

[Appendice A — Tabella di riferimento rapido](#appendice-a--tabella-di-riferimento-rapido)
[Appendice B — Glossario](#appendice-b--glossario)
[Fonti](#fonti)

---

# Parte I — Metodologia generale

## 1. Perché serve e cosa si deve produrre

Un'analisi di license compliance risponde a una domanda contrattuale: *stiamo usando software di terzi rispettando le condizioni con cui ci è stato concesso?* Il mancato rispetto di una licenza open source non è un problema "di forma": una licenza copyleft violata fa decadere la concessione stessa, trasformando l'uso del componente in violazione di copyright.

Le occasioni tipiche in cui l'analisi diventa obbligatoria:

- **rilascio di un prodotto** (on-prem, SDK, container, dispositivo embedded, applicazione mobile);
- **due diligence M&A o round di investimento** (è quasi sempre il primo documento richiesto);
- **richiesta di un cliente enterprise** che impone una clausola di indennizzo IP nel contratto;
- **conformità normativa** — nell'UE il *Cyber Resilience Act* impone la produzione di un SBOM in formato machine-readable per i prodotti con elementi digitali, con obblighi di reporting delle vulnerabilità sfruttate attivi dall'**11 settembre 2026** e piena applicazione dall'**11 dicembre 2027**; la documentazione tecnica va conservata **10 anni**;
- **cambio di modello di business**, tipicamente il passaggio da software distribuito a SaaS (che attiva le clausole di rete) o da progetto interno a prodotto commerciale.

Gli output attesi, in ordine di importanza:

| Artefatto | Contenuto | Destinatario |
|---|---|---|
| **SBOM** (CycloneDX o SPDX) | inventario completo con PURL, versione, licenza dichiarata, hash | cliente, autorità, tooling di sicurezza |
| **Report di compliance** | esito per componente, violazioni, eccezioni approvate | legale, product owner |
| **File NOTICE / THIRD-PARTY-LICENSES** | testi integrali delle licenze e attribuzioni | utente finale, spedito con il prodotto |
| **Written offer / source bundle** | sorgenti dei componenti copyleft, se distribuiti | utente finale |
| **Registro delle eccezioni** | deroghe approvate, con motivazione, scadenza e firmatario | audit |

## 2. Concetti fondamentali

**Declared vs. concluded license.** La *declared license* è quella che l'autore dichiara nei metadati (`License-Expression` in `METADATA`, campo `license` in `pyproject.toml`, README). La *concluded license* è quella che un revisore stabilisce dopo aver ispezionato il codice sorgente, gli header dei file e i componenti incorporati. Le due divergono più spesso di quanto ci si aspetti: un pacchetto dichiarato MIT può contenere un file copiato da un progetto GPL. Un audit serio si basa sulla concluded license per i componenti critici, sulla declared per il resto.

**Espressioni SPDX.** Lo standard per esprimere licenze in modo machine-readable è la *SPDX License Expression*: identificatori canonici (`MIT`, `Apache-2.0`, `GPL-3.0-or-later`) combinati con gli operatori `AND` (tutte le condizioni si applicano cumulativamente), `OR` (dual licensing, il destinatario sceglie) e `WITH` (eccezione, es. `GPL-2.0-only WITH Classpath-exception-2.0`). La differenza fra `AND` e `OR` è decisiva: `Apache-2.0 OR BSD-2-Clause` significa che potete usare la variante che vi conviene; `Apache-2.0 AND BSD-3-Clause` significa che dovete rispettarle entrambe.

**I quattro assi di obbligo.** Ogni licenza open source si può descrivere lungo quattro assi, e solo i primi due riguardano il caso trattato nella Parte II:

1. **disclosure del sorgente** — devo pubblicare il codice? Del solo componente, delle mie modifiche, o dell'intera applicazione?
2. **restrizioni d'uso** — posso usarlo in un prodotto commerciale? In qualsiasi campo di applicazione?
3. **attribuzione e notice** — devo includere copyright e testo di licenza nel prodotto?
4. **brevetti e marchi** — c'è una concessione di brevetto? Una clausola di ritorsione? Un divieto d'uso del nome?

**Il trigger dell'obbligo.** Il copyleft classico (GPL, LGPL, MPL, EPL) si attiva sulla **distribuzione**: finché il software gira solo sui vostri server e nessuno riceve una copia, nessun obbligo di disclosure scatta. Il copyleft di rete (AGPL, OSL, RPL, EUPL, SSPL) elimina questa distinzione: l'obbligo scatta anche solo **offrendo il software come servizio remoto**. È la differenza che, per un'azienda SaaS, separa un componente innocuo da un componente inutilizzabile.

## 3. Definire il perimetro dell'analisi

Prima di lanciare qualsiasi tool bisogna fissare quattro parametri, perché lo stesso componente può essere accettabile in uno scenario e inaccettabile in un altro.

**(a) Contesto di distribuzione.** Scegliere uno o più fra:

- *uso interno* — nessuna distribuzione, nessun accesso esterno via rete;
- *SaaS / servizio web* — l'utente interagisce via rete ma non riceve copia del software;
- *software distribuito* — on-prem, installer, app mobile, immagine container consegnata al cliente;
- *libreria / SDK ridistribuito* — il vostro codice viene a sua volta incorporato da terzi;
- *dispositivo embedded* — con i vincoli aggiuntivi di GPL-3.0 sulle "Installation Information" (anti-tivoization).

**(b) Licenza di destinazione del vostro progetto.** Serve a valutare la *compatibilità in entrata*: alcune combinazioni sono vietate a prescindere dalla vostra volontà. Esempi classici: Apache-2.0 è incompatibile con GPL-2.0-only (a causa della clausola brevettuale); GPL-2.0-only è incompatibile con GPL-3.0-only.

**(c) Profilo delle dipendenze da includere.** Non tutto il contenuto di un virtualenv finisce nel prodotto:

| Profilo | Include | Rilevanza compliance |
|---|---|---|
| runtime / production | dipendenze necessarie all'esecuzione | **alta** — è il perimetro obbligatorio |
| build / packaging | `setuptools`, `hatchling`, compilatori | bassa — normalmente non ridistribuiti |
| test / lint / dev | `pytest`, `ruff`, `mypy` | bassa, ma da documentare per completezza |
| opzionali (extras) | `pkg[extra]` | **variabile** — dipende dagli extra effettivamente abilitati |
| transitive | dipendenze delle dipendenze | **alta** — è dove si nascondono i problemi |

Il grosso delle violazioni reali si trova nelle **dipendenze transitive**, mai scelte esplicitamente da nessuno.

**(d) Modalità di incorporazione.** Import Python puro, estensione C compilata staticamente, binario di terze parti impacchettato dentro la wheel, invocazione di un eseguibile esterno via subprocess, chiamata a un servizio remoto. Sono situazioni giuridicamente diverse: solo la prima e la seconda creano quasi certamente un'"opera derivata"; l'ultima quasi certamente no.

## 4. Dove vivono i dati di licenza in un progetto Python

Python ha attraversato una transizione importante: **PEP 639** (stato *Final*, Core Metadata 2.4) ha introdotto i campi `License-Expression` e `License-File`, deprecando sia il vecchio campo libero `License` sia i classifier `License :: OSI Approved :: ...`. Nel `pyproject.toml` la chiave `project.license` è ora una **stringa** contenente un'espressione SPDX, affiancata da `project.license-files`.

```toml
[project]
name = "mio-progetto"
license = "Apache-2.0"                      # espressione SPDX (PEP 639)
license-files = ["LICENSE", "NOTICES/*"]    # glob, devono corrispondere a file reali
```

Nella pratica, in un ambiente reale convivono ancora quattro generazioni di metadati. L'ordine di affidabilità con cui vanno interrogate le fonti è:

1. **`License-Expression`** nel `METADATA` del `.dist-info` — espressione SPDX validata da PyPI in fase di upload. **Fonte autoritativa.**
2. **Classifier `License :: ...`** — vocabolario chiuso ma grossolano: `License :: OSI Approved :: BSD License` non dice *quale* BSD (2-Clause? 3-Clause? 4-Clause, che è problematica?).
3. **Campo `License`** libero — può contenere un identificatore, una frase, o l'intero testo della licenza.
4. **File `LICENSE` / `COPYING` / `NOTICE`** nel pacchetto installato — vanno letti e confrontati con il testo canonico (è ciò che fanno gli scanner tipo ScanCode).
5. **Header dei singoli file sorgente** — l'unico modo per scoprire codice di terze parti incorporato con licenza diversa da quella dichiarata.

Verifica manuale di cosa dichiara un pacchetto installato:

```bash
python - <<'PY'
from importlib import metadata
d = metadata.distribution("requests")
md = d.metadata
print("Name           :", md.get("Name"), md.get("Version"))
print("Metadata-Ver   :", md.get("Metadata-Version"))
print("License-Expr   :", md.get("License-Expression"))     # PEP 639
print("License (old)  :", (md.get("License") or "")[:120])
print("License-File   :", md.get_all("License-File"))
print("Classifiers    :", [c for c in md.get_all("Classifier", []) if c.startswith("License")])
PY
```

Output tipico su un pacchetto non ancora migrato a PEP 639:

```
Name           : requests 2.34.2
Metadata-Ver   : 2.1
License-Expr   : None
License (old)  : Apache-2.0
License-File   : None
Classifiers    : ['License :: OSI Approved :: Apache Software License']
```

Da qui la regola pratica: **qualunque licenza non ricavata da `License-Expression` va marcata con un livello di confidenza inferiore** e, se il componente è critico, verificata a mano sul file `LICENSE`.

## 5. La pipeline in sette fasi

```
┌────────────────────┐
│ 1. INVENTARIO      │  risolvere l'albero completo delle dipendenze
└─────────┬──────────┘  (lockfile, non requirements.txt "aperto")
          ▼
┌────────────────────┐
│ 2. ESTRAZIONE      │  leggere i metadati di licenza da ogni distribuzione
└─────────┬──────────┘
          ▼
┌────────────────────┐
│ 3. NORMALIZZAZIONE │  mappare tutto su identificatori SPDX canonici
└─────────┬──────────┘
          ▼
┌────────────────────┐
│ 4. ARRICCHIMENTO   │  scan del sorgente per i componenti critici / UNKNOWN
└─────────┬──────────┘  (concluded license, codice vendored, binari)
          ▼
┌────────────────────┐
│ 5. VALUTAZIONE     │  applicare la policy: allow / review / deny
└─────────┬──────────┘
          ▼
┌────────────────────┐
│ 6. REMEDIATION     │  sostituire, isolare, chiedere eccezione, conformarsi
└─────────┬──────────┘
          ▼
┌────────────────────┐
│ 7. ATTESTAZIONE    │  SBOM firmato + NOTICE + report archiviati
└────────────────────┘
```

**Fase 1 — Inventario.** L'input corretto non è `requirements.txt` con vincoli aperti (`requests>=2.0`), ma un **lockfile risolto** (`uv.lock`, `poetry.lock`, `requirements.txt` prodotto da `pip-compile`, `pdm.lock`) oppure l'ambiente virtuale effettivamente installato. Motivo: le licenze cambiano fra versioni. Casi reali: `mongomock`, `iText`, `Redis`, `Elasticsearch`, `Terraform`, `HashiCorp Vault` hanno tutti cambiato licenza in senso restrittivo in una specifica release. Un vincolo aperto significa che la build di domani può introdurre una licenza vietata senza che nessuno tocchi il codice.

```bash
# ambiente riproducibile a partire dal lock
uv sync --frozen --no-dev            # oppure: poetry install --sync --without dev
# oppure, per un audit isolato che non tocca il vostro venv:
uv venv .audit && uv pip install --python .audit/bin/python -r requirements.lock
```

**Fase 2 — Estrazione.** Vedi §4. Automatizzata dallo script in §14 o da `pip-licenses`.

**Fase 3 — Normalizzazione.** Portare tutto sul vocabolario SPDX. Utile la libreria `license-expression` (dello stesso team di ScanCode), che sa fare parsing e normalizzazione delle espressioni:

```python
from license_expression import get_spdx_licensing
lic = get_spdx_licensing()
e = lic.parse("Apache 2.0 OR BSD-2-Clause", validate=False)
print(lic.validate("Apache-2.0 OR BSD-2-Clause"))
```

**Fase 4 — Arricchimento.** Per i componenti che risultano `UNKNOWN`, che contengono binari, o che sono critici per il prodotto, serve uno scan del sorgente (ScanCode Toolkit, FOSSology, OSS Review Toolkit). È la fase costosa: va applicata selettivamente, non a tutto l'albero.

**Fase 5 — Valutazione.** Applicazione della policy formalizzata (§12).

**Fase 6 — Remediation.** Vedi §17.

**Fase 7 — Attestazione.** Generazione di SBOM, NOTICE e report; archiviazione immutabile associata alla release (tag Git + artefatto in registry, idealmente con attestazione firmata).

## 6. Toolchain di riferimento

| Strumento | Cosa fa | Quando usarlo | Limiti |
|---|---|---|---|
| **`pip-licenses`** (5.5.x) | dump delle licenze dell'ambiente installato; formati table/markdown/json/csv; `--fail-on`, `--allow-only`, `--from=expression\|classifier\|mixed\|all` | check rapido, gate CI leggero | vede solo ciò che è installato; nessuna analisi del sorgente |
| **`licensecheck`** (2026.x, richiede Python ≥3.12) | confronta le licenze delle dipendenze con la licenza *del vostro progetto* e segnala le incompatibilità; `--only-licenses`, `--fail-licenses`, `--zero` per CI | verifica di compatibilità in entrata | matrice di compatibilità semplificata, non tiene conto del tipo di linking |
| **`cyclonedx-bom`** → CLI `cyclonedx-py` (7.3.x) | genera SBOM CycloneDX da environment / requirements / poetry / pipenv; `--gather-license-texts` incorpora i testi | produzione dell'SBOM ufficiale | è un generatore, non un valutatore di policy |
| **`syft`** (Anchore) | SBOM da filesystem, immagini container, archivi; CycloneDX e SPDX | quando il deliverable è un **container**, non solo il venv | rileva anche pacchetti OS (deb/apk/rpm), che vanno valutati separatamente |
| **`scancode-toolkit`** | scanner del *sorgente*: riconosce licenze da header, testi, frammenti; produce concluded license | audit approfondito, componenti UNKNOWN, codice vendored | lento (ore su codebase grandi), output rumoroso da triagiare |
| **OSS Review Toolkit (ORT)** | orchestrazione completa: analyzer → scanner → evaluator (policy in Kotlin DSL) → reporter (NOTICE, SBOM) | organizzazioni con processo strutturato e molti progetti | curva di apprendimento e infrastruttura non banali |
| **FOSSology** | server di analisi con workflow di revisione umana e archivio storico delle decisioni | quando serve tracciabilità formale delle decisioni per audit | richiede deployment e gestione |
| **`reuse`** (FSFE) | verifica che *ogni file del vostro progetto* dichiari copyright e licenza (specifica REUSE) | igiene del codice proprio, non delle dipendenze | non analizza le dipendenze |
| **`pip-audit`** | vulnerabilità (non licenze) | complementare: SBOM condiviso fra i due processi | fuori perimetro licenze |

Installazione dell'insieme minimo:

```bash
uv pip install pip-licenses cyclonedx-bom license-expression
# scanner del sorgente, in ambiente separato (dipendenze pesanti)
uv tool install scancode-toolkit
```

## 7. Trappole ricorrenti e falsi positivi

**Classifier ambigui.** `License :: OSI Approved :: BSD License` copre BSD-2-Clause, BSD-3-Clause e BSD-4-Clause. La 4-Clause contiene la famigerata *advertising clause*, incompatibile con la GPL. Analogamente `GNU General Public License (GPL)` senza versione non dice se è v2, v3, "only" o "or later" — e la differenza fra `GPL-2.0-only` e `GPL-2.0-or-later` cambia completamente le opzioni di compatibilità.

**Dual licensing letto come congiunzione.** `MIT OR GPL-3.0-only` è un regalo: potete prendere MIT. Uno strumento che tratta l'espressione come stringa opaca la marcherà come GPL e produrrà un falso positivo. Verificare sempre che il parser gestisca gli operatori SPDX.

**Divergenza fra dichiarato e reale.** Casi frequenti in Python: pacchetti che dichiarano MIT ma incorporano (`vendor`izzato) codice di terzi con altra licenza; wheel che impacchettano librerie native precompilate (`libssl`, `ffmpeg`, `libjpeg`, driver di database) la cui licenza non compare da nessuna parte nei metadati. Ispezionare il contenuto della wheel:

```bash
python -m zipfile -l dist/pacchetto-1.0-cp311-*.whl | grep -Ei '\.(so|dll|dylib|a)$'
unzip -l "$(pip cache dir)"/**/pacchetto*.whl 2>/dev/null | grep -Ei 'LICENSE|COPYING|NOTICE'
```

**Fork e pacchetti "mirror".** Un fork su PyPI può avere licenza diversa dall'upstream. `python-Levenshtein` è GPL-2.0-or-later, mentre `RapidFuzz` — che offre funzionalità sovrapponibili — è MIT: sostituzione a costo quasi nullo che elimina un blocco copyleft.

**Licenze di dati e modelli.** Un pacchetto Python può essere MIT ma scaricare a runtime un modello con licenza non commerciale (`CC-BY-NC`), pesi con *responsible AI license* (RAIL, OpenRAIL), o dataset con restrizioni d'uso. **Nessun tool di license scanning per Python rileva questo caso**: va gestito con una checklist manuale sui componenti che scaricano artefatti esterni. È il rischio più sottovalutato nei progetti di machine learning.

**Font, icone, asset.** File `.ttf`, sprite, icon set inclusi in pacchetti frontend hanno licenze proprie (OFL, CC-BY-ND) che non compaiono nei metadati Python.

**Assenza di licenza.** Un pacchetto senza alcuna licenza dichiarata **non è di pubblico dominio**: per default è "tutti i diritti riservati" e non ne avete alcun diritto d'uso oltre quelli di legge. Un `UNKNOWN` è, giuridicamente, il caso peggiore — più grave di una GPL identificata.

**Rumore da testo di licenza.** Gli scanner che estraggono anche i testi (`--gather-license-texts` di `cyclonedx-py`) inseriscono nell'SBOM entry con `license.name` del tipo `"declared license file: LICENSE"`. Vanno filtrate prima di applicare la policy, altrimenti generano falsi `UNKNOWN`.

## 8. Artefatti, conservazione e obblighi normativi

Ogni release deve avere il proprio set di artefatti, immutabile e collegato al commit:

```
release/v2.4.0/
├── sbom.cdx.json              # CycloneDX 1.6, generato dal lockfile
├── license-report.md          # esito della policy, leggibile
├── license-report.json        # stesso contenuto, machine-readable
├── THIRD-PARTY-NOTICES.txt    # testi integrali + attribuzioni
├── exceptions.json            # deroghe approvate, con firmatario e scadenza
└── attestation.intoto.jsonl   # opzionale: attestazione firmata
```

Sul fronte normativo europeo, il *Cyber Resilience Act* richiede al fabbricante di "identificare e documentare i componenti del prodotto, anche mediante la redazione di un SBOM in un formato comunemente usato e leggibile da macchina" (Allegato I), con conservazione della documentazione tecnica per **dieci anni** dall'immissione sul mercato. CycloneDX e SPDX sono entrambi formati accettabili. Le scadenze rilevanti: **11 settembre 2026** per gli obblighi di segnalazione di vulnerabilità sfruttate attivamente e incidenti gravi, **11 dicembre 2027** per la piena applicazione.

Nota pratica: l'SBOM prodotto per il CRA e quello prodotto per la license compliance **devono essere lo stesso artefatto**. Mantenerne due è una fonte garantita di divergenza.

---

# Parte II — Caso specifico: obbligo di pubblicazione del sorgente e limitazioni all'uso commerciale

## 9. Riformulare le due domande in criteri verificabili

Le due domande di partenza vanno tradotte in condizioni che uno script possa valutare.

### Domanda 1 — "Obbliga a pubblicare il codice sorgente?"

La risposta dipende da **cosa** deve essere pubblicato e da **quando** scatta l'obbligo. Tre casi distinti:

| Classe | Cosa va pubblicato | Trigger | Impatto su un prodotto proprietario |
|---|---|---|---|
| **Copyleft di rete** | l'intera opera derivata, compreso il vostro codice | distribuzione **oppure** semplice interazione via rete con l'utente | **bloccante anche per SaaS puro** |
| **Copyleft forte** | l'intera opera derivata, compreso il vostro codice | distribuzione a terzi | bloccante se distribuite; tollerabile se usate solo internamente |
| **Copyleft debole** | solo il componente stesso e le modifiche ad esso apportate | distribuzione del componente (anche dentro il vostro prodotto) | gestibile: obbliga a pubblicare le *vostre patch* al componente e a consentirne la sostituzione |

La distinzione fra copyleft forte e di rete è quella che, in pratica, discrimina più decisioni. Un'azienda che vende esclusivamente SaaS può convivere con una GPL-3.0 usata lato server (nessuna distribuzione ⇒ nessun obbligo), ma **non** con una AGPL-3.0, la cui §13 impone di offrire il Corresponding Source a chiunque interagisca con il software attraverso una rete.

Va aggiunto un caveat sul copyleft debole nel contesto Python: LGPL è scritta pensando al linking C. Un `import` Python è dinamico e in generale ricade nel caso "uso della libreria non modificata", che obbliga a fornire il sorgente della libreria e a consentire all'utente di sostituirla con una versione modificata — non a pubblicare la vostra applicazione. Ma se **modificate** il pacchetto LGPL, o se lo impacchettate in un binario congelato (PyInstaller, Nuitka, container distroless senza possibilità di sostituzione), il quadro cambia e va valutato con il legale.

### Domanda 2 — "Limita l'uso commerciale?"

Anche qui, sotto la stessa etichetta si nascondono meccanismi diversi:

| Meccanismo | Esempi | Effetto |
|---|---|---|
| **Divieto esplicito di uso commerciale** | `CC-BY-NC-*`, `PolyForm-Noncommercial`, licenze accademiche "research only" | uso vietato in qualsiasi prodotto o servizio a pagamento |
| **Divieto di rivendita / hosting** | `Commons-Clause`, `Elastic-2.0`, `Confluent-Community` | potete usarlo internamente ma non offrirlo come servizio ai clienti |
| **Licenza a scadenza (source-available)** | `BUSL-1.1` | uso in produzione limitato fino alla *Change Date*, dopo la quale il codice diventa open source |
| **Obbligo di rilascio dello stack di servizio** | `SSPL-1.0` | tecnicamente non un divieto, ma un onere così ampio da rendere l'uso commerciale impraticabile |
| **Restrizione di campo d'uso** | licenza JSON ("shall be used for Good, not Evil"), RAIL/OpenRAIL per i modelli ML | vincolo non verificabile automaticamente, spesso rende la licenza non-open per definizione OSI |
| **No-derivatives** | `CC-BY-ND-*` | impedisce patch, porting e adattamenti: incompatibile con l'uso in un prodotto software |

Punto importante: **le licenze open source approvate OSI non limitano mai l'uso commerciale.** GPL, AGPL e LGPL permettono esplicitamente l'uso e la vendita commerciale — impongono obblighi di *reciprocità*, non divieti. Confondere "copyleft" con "vietato in ambito commerciale" è l'errore più comune in questo tipo di analisi e produce blocchi ingiustificati. Le licenze che limitano davvero l'uso commerciale sono in gran parte **non-OSI**: source-available (BUSL, Elastic, SSPL), Creative Commons NC, PolyForm.

Un secondo punto altrettanto importante: **un componente può essere problematico su entrambi gli assi**. SSPL e AGPL rientrano contemporaneamente nella prima e nella seconda categoria.

## 10. Tassonomia operativa delle licenze

Tabella di classificazione da usare come base per la policy. La colonna "Source disclosure" risponde alla Domanda 1, la colonna "Uso commerciale" alla Domanda 2.

### Permissive — nessun obbligo di disclosure, nessun limite commerciale

| SPDX ID | Note |
|---|---|
| `MIT`, `MIT-0` | attribuzione |
| `BSD-2-Clause`, `BSD-3-Clause` | attribuzione; `BSD-4-Clause` (advertising clause) è invece problematica |
| `Apache-2.0` | attribuzione + NOTICE + concessione brevettuale con clausola di ritorsione |
| `ISC`, `0BSD`, `Zlib`, `BSL-1.0` | attribuzione minima o nulla |
| `PSF-2.0`, `Python-2.0` | licenza di CPython |
| `Unlicense`, `CC0-1.0` | rinuncia ai diritti; `CC0` esclude esplicitamente i brevetti |
| `BlueOak-1.0.0` | permissiva moderna, linguaggio semplificato |

### Copyleft debole — disclosure limitata al componente

| SPDX ID | Ambito dell'obbligo | Uso commerciale |
|---|---|---|
| `LGPL-2.1-*`, `LGPL-3.0-*` | libreria + modifiche; l'utente deve poter sostituire la libreria | libero |
| `MPL-2.0` | **per file**: solo i file coperti che avete modificato | libero |
| `EPL-2.0` | modulo modificato | libero |
| `CDDL-1.0`, `CDDL-1.1` | per file, simile a MPL | libero |
| `Artistic-2.0`, `Ms-RL` | componente | libero |

MPL-2.0 è la licenza copyleft più facile da rispettare in un prodotto proprietario: se non modificate i file del componente, non avete alcun obbligo di disclosure oltre alla notice. È il motivo per cui `certifi` (MPL-2.0) compare in praticamente ogni progetto Python senza creare problemi.

### Copyleft forte — disclosure dell'intera opera derivata alla distribuzione

| SPDX ID | Note |
|---|---|
| `GPL-2.0-only`, `GPL-2.0-or-later` | `-only` è incompatibile con Apache-2.0 e con GPL-3.0 |
| `GPL-3.0-only`, `GPL-3.0-or-later` | clausole anti-tivoization e anti-DRM; rilevanti per embedded |
| `CECILL-2.1` | copyleft francese, compatibile GPL |
| `GPL-*-with-*-exception` | l'eccezione (es. Classpath) può ridurre l'ambito: **leggerla sempre** |

### Copyleft di rete — disclosure anche senza distribuzione

| SPDX ID | Trigger | Uso commerciale |
|---|---|---|
| `AGPL-3.0-only`, `AGPL-3.0-or-later` | §13: interazione con l'utente attraverso una rete | libero, ma di fatto proibitivo per SaaS proprietario |
| `OSL-3.0` | "External Deployment" equiparata alla distribuzione | idem |
| `RPL-1.5` | "Deployment", incluso l'uso interno come servizio | idem |
| `EUPL-1.2` | la definizione di "Distribution or Communication" copre il *making available* online: chiude esplicitamente la SaaS loophole | idem |
| `SSPL-1.0` | offrire il software come servizio obbliga a rilasciare l'intero stack di gestione | **di fatto bloccante** |

### Non commerciali e source-available — limitano l'uso

| SPDX ID | Restrizione |
|---|---|
| `CC-BY-NC-*`, `CC-BY-NC-SA-*`, `CC-BY-NC-ND-*` | uso commerciale vietato |
| `PolyForm-Noncommercial-1.0.0` | uso commerciale vietato |
| `PolyForm-Small-Business-1.0.0` | consentito solo sotto soglie di fatturato/dipendenti |
| `BUSL-1.1` | uso in produzione limitato dall'*Additional Use Grant* fino alla Change Date |
| `Elastic-2.0` | vietato offrire il prodotto come servizio gestito a terzi |
| `Commons-Clause` (addendum) | vietato "vendere" il software, incluso l'hosting a pagamento |
| `SSPL-1.0` | vedi sopra |
| `JSON` | clausola "Good, not Evil": non-libera, non verificabile |
| `CC-BY-ND-*` | vietate le opere derivate |
| *nessuna licenza* | **tutti i diritti riservati**: nessun diritto d'uso |

## 11. Matrice decisionale per contesto di distribuzione

Il verdetto su una categoria dipende dal contesto scelto in §3(a). `A` = ammesso, `R` = revisione, `D` = vietato.

| Categoria | Uso interno | SaaS proprietario | Software distribuito on-prem | Libreria / SDK ridistribuito | Embedded |
|---|---|---|---|---|---|
| Permissive | A | A | A (con NOTICE) | A (con NOTICE) | A (con NOTICE) |
| Copyleft debole (MPL/EPL/CDDL, non modificato) | A | A | A + NOTICE + source del componente | R | R |
| Copyleft debole (LGPL, non modificato, import dinamico) | A | A | R — garantire sostituibilità | R | **D** se il firmware impedisce la sostituzione |
| Copyleft debole **modificato** | A | A | **D** senza pubblicazione delle modifiche | **D** | **D** |
| Copyleft forte (GPL) | A | A — nessuna distribuzione | **D** per prodotto proprietario | **D** | **D** |
| Copyleft di rete (AGPL/OSL/RPL/EUPL) | A | **D** | **D** | **D** | **D** |
| SSPL | R | **D** | **D** | **D** | **D** |
| Non commerciale / source-available | **D** se l'attività è commerciale | **D** | **D** | **D** | **D** |
| Licenza sconosciuta / assente | **D** | **D** | **D** | **D** | **D** |

Due letture non ovvie di questa matrice:

- una GPL lato server in un SaaS **non** è una violazione: il trigger è la distribuzione, che non avviene. È però un rischio strategico, perché basta un cambio di modello (offrire una versione on-prem, distribuire un container al cliente) per trasformarla in violazione. Molte organizzazioni la classificano `review` invece di `allow` proprio per questo;
- una licenza non commerciale è bloccante **anche per uso puramente interno**, se l'organizzazione è un'impresa commerciale: `CC-BY-NC` vieta l'uso "primarily intended for or directed toward commercial advantage", non solo la rivendita.

## 12. Policy machine-readable

La policy va versionata insieme al codice e usata come unica fonte di verità sia dal gate automatico sia dalla revisione manuale.

**`compliance/policy.json`**

```json
{
  "$comment": "Policy di license compliance - profilo: SaaS proprietario + distribuzione container on-prem",
  "context": "distributed",
  "project_license": "LicenseRef-Proprietary",

  "deny_categories": ["non_commercial", "network_copyleft", "strong_copyleft"],
  "review_categories": ["weak_copyleft"],
  "allow_categories": ["permissive"],

  "deny_licenses": [
    "SSPL-1.0", "BUSL-1.1", "Elastic-2.0", "Commons-Clause",
    "CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "CC-BY-ND-4.0",
    "PolyForm-Noncommercial-1.0.0", "PolyForm-Small-Business-1.0.0",
    "JSON", "BSD-4-Clause", "Parity-7.0.0"
  ],

  "allow_licenses": [
    "MIT", "MIT-0", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0",
    "ISC", "0BSD", "Zlib", "PSF-2.0", "Python-2.0", "Unlicense",
    "CC0-1.0", "BSL-1.0", "BlueOak-1.0.0"
  ],

  "exceptions": {
    "certifi": "MPL-2.0 usata senza modifiche ai file del pacchetto - LEGAL-118 - rev. 2027-01-31",
    "chardet": "LGPL-2.1+ importata dinamicamente e non modificata; sostituibile dall'utente - LEGAL-142 - rev. 2027-01-31"
  },

  "unknown_verdict": "review"
}
```

Equivalente in `pyproject.toml` per il gate leggero basato su `pip-licenses`:

```toml
[tool.pip-licenses]
from = "mixed"
format = "markdown"
with-authors = true
with-urls = true
fail-on = "GPL-2.0-only;GPL-2.0-or-later;GPL-3.0-only;GPL-3.0-or-later;AGPL-3.0-only;AGPL-3.0-or-later;SSPL-1.0;BUSL-1.1;Elastic-2.0;CC-BY-NC-4.0;OSL-3.0;RPL-1.5;EUPL-1.2"
ignore-packages = "pip;setuptools;wheel"
```

> Attenzione: `--fail-on` di `pip-licenses` fa matching sulla stringa. Con `--from=mixed` la stessa licenza può presentarsi come `GPL-3.0-only` o come `GNU General Public License v3 (GPLv3)`: elencare **entrambe** le forme, oppure usare `--partial-match` con termini come `GPL`, accettando i falsi positivi su `LGPL` e `AGPL`. È il limite che giustifica lo script della §14.

## 13. Procedura operativa passo-passo

### Passo 1 — Ambiente riproducibile e isolato

```bash
# ricostruire esattamente le dipendenze di produzione dal lockfile
uv venv .audit
uv pip install --python .audit/bin/python --requirement requirements.lock
# oppure, con Poetry:
#   poetry export --without-hashes --only main -o requirements.lock
```

Non fare l'audit sul venv di sviluppo: `pytest`, `mypy` e i loro alberi transitivi inquinano il risultato con componenti che non finiranno mai nel prodotto.

### Passo 2 — Prima passata: inventario e conteggio

```bash
source .audit/bin/activate
pip-licenses --from=mixed --format=markdown --with-urls --with-authors \
             --output-file compliance/inventory.md
pip-licenses --from=mixed --summary --format=plain
```

`--summary` dà immediatamente la distribuzione delle licenze: se compaiono voci GPL/AGPL o `UNKNOWN`, la seconda fase è obbligatoria.

### Passo 3 — Generazione dell'SBOM

```bash
cyclonedx-py environment .audit/bin/python \
    --output-format JSON --spec-version 1.6 \
    --gather-license-texts \
    --output-file compliance/sbom.cdx.json
```

Se il deliverable è un'immagine container, l'SBOM va prodotto sull'immagine, non sul venv — così vengono catturate anche le librerie di sistema:

```bash
syft packages docker:myorg/myapp:2.4.0 -o cyclonedx-json=compliance/sbom-image.cdx.json
```

### Passo 4 — Interrogazione dell'SBOM sui due criteri

Query rapida per individuare i componenti con licenza in deny-list, direttamente sull'SBOM (utile perché funziona anche su SBOM prodotti da altri tool o forniti da terzi):

```bash
jq -r --argjson deny '[
  "GPL-2.0-only","GPL-2.0-or-later","GPL-3.0-only","GPL-3.0-or-later",
  "AGPL-3.0-only","AGPL-3.0-or-later","OSL-3.0","RPL-1.5","EUPL-1.2",
  "SSPL-1.0","BUSL-1.1","Elastic-2.0","CC-BY-NC-4.0","CC-BY-ND-4.0"
]' '
  .components[]
  | . as $c
  | [ .licenses[]? | (.expression // .license.id // empty) ] as $ids
  | select( any($ids[]; . as $i | $deny | index($i)) )
  | "\($c.name)==\($c.version)\t\($ids | join(", "))"
' compliance/sbom.cdx.json
```

Esempio di output:

```
Levenshtein==0.27.4	GPL-2.0-or-later
python-Levenshtein==0.27.4	GPL-2.0-or-later
```

Elenco dei componenti **senza** identificatore SPDX (i candidati alla revisione manuale):

```bash
jq -r '.components[] | select( [ .licenses[]? | (.expression // .license.id // empty) ] | length == 0 )
       | "\(.name)==\(.version)"' compliance/sbom.cdx.json
```

### Passo 5 — Audit con policy completa

Esecuzione dello script della §14, che applica categorie, eccezioni e livelli di confidenza:

```bash
python compliance/license_audit.py \
    --policy compliance/policy.json \
    --format markdown \
    --output compliance/license-report.md \
    --fail-on deny,unknown
echo "exit code: $?"
```

Esempio di report prodotto:

```markdown
# Report di license compliance

Componenti analizzati: **45**

| Esito | Componenti |
|---|---|
| deny | 2 |
| review | 6 |
| allow | 37 |

## Dettaglio

| Pacchetto | Versione | Licenza | Fonte | Categoria | Esito | Note |
|---|---|---|---|---|---|---|
| Levenshtein | 0.27.4 | `GPL-2.0-or-later` | expression | strong_copyleft | **deny** | categoria vietata: strong_copyleft |
| python-Levenshtein | 0.27.4 | `GPL-2.0-or-later` | license-field | strong_copyleft | **deny** | categoria vietata: strong_copyleft |
| certifi | 2026.7.22 | `MPL-2.0` | classifier | weak_copyleft | **review** | categoria da valutare in base al tipo di linking/distribuzione |
| pandas | 3.0.5 | `BSD-3-Clause` | classifier | permissive | **review** | licenza dedotta da 'classifier' (non PEP 639); classifier ambiguo: confermare la variante esatta |
```

### Passo 6 — Verifica di compatibilità con la licenza del progetto

```bash
licensecheck --format markdown --zero \
             --fail-licenses GPL-3.0-only AGPL-3.0-only SSPL-1.0 \
             --show-only-failing
```

Utile come secondo parere indipendente: `licensecheck` ragiona sulla compatibilità con la licenza dichiarata del vostro progetto, non su una deny-list statica.

### Passo 7 — Approfondimento sui componenti `deny`, `review` e `UNKNOWN`

Per ciascuno:

```bash
# a) leggere il testo di licenza effettivamente spedito
python - <<'PY'
from importlib import metadata
from pathlib import Path
d = metadata.distribution("nome_pacchetto")
for f in d.files or []:
    if Path(str(f)).name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE")):
        print("=" * 70, f)
        print(d.locate_file(f).read_text(errors="replace")[:3000])
PY

# b) scan del sorgente (concluded license, codice vendored, binari)
scancode --license --copyright --package --json-pp scan.json \
         --processes 4 .audit/lib/python3.*/site-packages/nome_pacchetto

# c) individuare binari nativi non dichiarati
find .audit/lib/python3.*/site-packages/nome_pacchetto \
     \( -name '*.so' -o -name '*.dll' -o -name '*.dylib' \) -print
```

### Passo 8 — Determinare *perché* la dipendenza è presente

Prima di rimuovere un componente `deny` bisogna sapere chi lo tira dentro:

```bash
uv pip tree --package Levenshtein --invert
# oppure
pipdeptree --reverse --packages Levenshtein
```

Spesso la GPL non è una vostra scelta ma un extra opzionale di una libreria che usate: disattivare l'extra risolve il problema senza toccare l'architettura.

### Passo 9 — Remediation

Vedi §17.

### Passo 10 — Produzione degli artefatti finali

```bash
# file NOTICE con i testi delle licenze
pip-licenses --from=mixed --with-license-file --no-license-path \
             --format=plain-vertical --output-file compliance/THIRD-PARTY-NOTICES.txt

# congelamento degli artefatti insieme al tag di release
git add compliance/ && git commit -m "compliance: artefatti release v2.4.0"
git tag -s v2.4.0 -m "release 2.4.0"
```

## 14. Script di audit completo

Lo script implementa la logica descritta: risoluzione della licenza con priorità PEP 639 → classifier → campo libero, normalizzazione SPDX, classificazione in categorie, applicazione della policy con eccezioni, marcatura del livello di confidenza, e exit code per la CI. **Dipende solo dalla standard library.**

Salvarlo come `compliance/license_audit.py`:

```python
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
```

Esecuzione:

```bash
python compliance/license_audit.py --policy compliance/policy.json \
       --format json -o compliance/license-report.json --fail-on deny,unknown
```

## 15. Gate automatico in CI/CD

### GitHub Actions

**`.github/workflows/license-compliance.yml`**

```yaml
name: License compliance

on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: "0 4 * * 1"   # ricontrollo settimanale: le licenze upstream cambiano

permissions:
  contents: read

jobs:
  licenses:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup uv
        uses: astral-sh/setup-uv@v5
        with:
          enable-cache: true

      - name: Ambiente di produzione riproducibile
        run: |
          uv venv .audit
          uv pip install --python .audit/bin/python -r requirements.lock

      - name: Genera SBOM CycloneDX
        run: |
          uv pip install --python .audit/bin/python cyclonedx-bom
          .audit/bin/cyclonedx-py environment .audit/bin/python \
            --output-format JSON --spec-version 1.6 \
            --output-file sbom.cdx.json

      - name: Audit licenze contro la policy
        id: audit
        run: |
          .audit/bin/python compliance/license_audit.py \
            --policy compliance/policy.json \
            --format markdown --output license-report.md \
            --fail-on deny,unknown

      - name: Pubblica il report nel job summary
        if: always()
        run: cat license-report.md >> "$GITHUB_STEP_SUMMARY"

      - name: Archivia gli artefatti
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: license-compliance-${{ github.sha }}
          path: |
            sbom.cdx.json
            license-report.md
          retention-days: 90
```

Tre scelte progettuali di questo workflow:

- il job gira anche **a schedule** e non solo sulle PR: una licenza upstream può cambiare senza che il vostro repository venga toccato;
- l'audit avviene sull'ambiente **installato dal lockfile**, non su un parsing statico dei requirements: è l'unico modo per catturare le transitive reali;
- gli artefatti vengono conservati sempre (`if: always()`), anche quando il gate fallisce — servono per la triage.

### Pre-commit (feedback locale rapido)

**`.pre-commit-config.yaml`**

```yaml
repos:
  - repo: local
    hooks:
      - id: license-audit
        name: audit licenze dipendenze
        entry: python compliance/license_audit.py --policy compliance/policy.json --fail-on deny
        language: system
        pass_filenames: false
        files: ^(requirements\.lock|pyproject\.toml|uv\.lock|poetry\.lock)$
```

Il hook si attiva solo quando cambiano i file che descrivono le dipendenze: non rallenta i commit ordinari.

### Politica di severità consigliata

| Esito | PR di feature | Merge su `main` | Release |
|---|---|---|---|
| `deny` | blocca | blocca | blocca |
| `unknown` | avvisa | blocca | blocca |
| `review` | avvisa | avvisa + richiede label `legal-reviewed` | blocca senza eccezione registrata |

## 16. Gestione delle eccezioni e dei falsi positivi

Un gate senza meccanismo di deroga viene aggirato entro due settimane (tipicamente con `# noqa` di massa o disabilitando il job). Il registro delle eccezioni serve a rendere la deroga tracciabile invece che invisibile.

**Requisiti minimi di un'eccezione:**

| Campo | Perché |
|---|---|
| componente e **range di versioni** | l'eccezione non deve sopravvivere a un major upgrade |
| licenza rilevata | per accorgersi se cambia |
| motivazione tecnica | es. "import dinamico non modificato" |
| contesto d'uso approvato | es. "solo build interne, non nel container distribuito" |
| approvatore e data | responsabilità |
| **data di scadenza** | forza la rivalutazione |
| ticket di riferimento | tracciabilità |

**`compliance/exceptions.json`**

```json
{
  "exceptions": [
    {
      "package": "chardet",
      "versions": ">=5.0,<6.0",
      "license": "LGPL-2.1-or-later",
      "rationale": "importata dinamicamente, non modificata; l'utente può sostituire la libreria nel venv del container",
      "scope": "container on-prem, non nel SDK ridistribuito",
      "approved_by": "legal@example.com",
      "approved_on": "2026-02-03",
      "expires_on": "2027-01-31",
      "ticket": "LEGAL-142"
    }
  ]
}
```

**Triage dei falsi positivi più comuni:**

| Sintomo | Causa | Azione |
|---|---|---|
| pacchetto permissivo classificato `review` | licenza dedotta da classifier ambiguo (`BSD License`) | leggere il file `LICENSE`, registrare la variante esatta in un file di override |
| `UNKNOWN` su pacchetto noto | metadati assenti o campo `License` con l'intero testo | scan con ScanCode; contribuire un fix upstream a `pyproject.toml` |
| dual license marcata come copyleft | parser che non gestisce `OR` | usare `license-expression` per il parsing; verificare lo script |
| GPL rilevata su un pacchetto che non usate | dipendenza di un extra opzionale o di un tool di build | `uv pip tree --invert`; escludere l'extra; separare i profili dev/prod |
| licenza diversa fra `--from=classifier` e `--from=expression` | pacchetto migrato parzialmente a PEP 639 | dare priorità a `License-Expression` |
| SBOM con licenze "declared license file: LICENSE" | rumore di `--gather-license-texts` | filtrare le entry con `license.name` non SPDX prima della valutazione |

## 17. Strategie di remediation

In ordine di preferenza — dalla soluzione più pulita alla più costosa.

**1. Sostituzione con un equivalente permissivo.** Quasi sempre la strada migliore. Esempi concreti nell'ecosistema Python:

| Componente problematico | Licenza | Alternativa | Licenza |
|---|---|---|---|
| `python-Levenshtein` | GPL-2.0-or-later | `rapidfuzz` | MIT |
| `mysql-connector-python` (GPL con FOSS exception) | GPL-2.0 | `PyMySQL` | MIT |
| `pyfiglet` (GPL nelle vecchie release) | GPL-2.0 | versioni recenti o `art` | MIT |
| librerie PDF GPL (`pdftotext` da poppler-utils) | GPL-2.0 | `pypdf`, `pdfminer.six` | BSD/MIT |

**2. Rimozione dell'extra o del percorso di codice.** Se la dipendenza arriva da un extra opzionale (`pkg[fast]`, `pkg[gpl]`), disabilitarlo e accettare la variante pure-Python o meno performante.

**3. Isolamento a livello di processo.** Se il componente copyleft è indispensabile, eseguirlo come **processo separato** con interfaccia a linea di comando o via IPC/HTTP, distribuendolo come componente autonomo con il proprio sorgente. La "mera aggregazione" di programmi indipendenti non crea un'opera derivata. È una strategia legittima ma **non un trucco**: va progettata seriamente (nessuna linking, nessuna condivisione di strutture dati interne, interfaccia generica) e validata dal legale. Non funziona con l'AGPL se il processo separato serve gli stessi utenti attraverso la stessa rete.

**4. Conformarsi all'obbligo.** Per il copyleft debole spesso è banale: includere il sorgente del componente (o un'offerta scritta), il testo della licenza, e garantire la sostituibilità. Costo quasi nullo, e va comunque fatto per la parte di attribuzione.

**5. Licenza commerciale.** Molti progetti copyleft sono a **dual licensing** (Qt, MySQL, iText, Highsoft): l'autore vende una licenza commerciale che esonera dagli obblighi copyleft. Se il componente non è sostituibile, è spesso la strada più rapida.

**6. Riscrittura interna.** Ultima risorsa, giustificata solo per componenti piccoli e ben definiti. Attenzione: chi riscrive non deve aver letto il codice originale, altrimenti il risultato è comunque potenzialmente derivato (*clean room*).

**Cosa non fare mai:** cambiare l'intestazione di licenza di codice altrui; assumere che "tanto nessuno se ne accorge"; considerare accettabile un `UNKNOWN`; rimuovere un file `LICENSE` dal pacchetto ridistribuito.

## 18. Checklist finale

**Setup (una tantum)**

- [ ] Contesto di distribuzione documentato e approvato dal legale
- [ ] Licenza di destinazione del progetto dichiarata via PEP 639 in `pyproject.toml`
- [ ] `compliance/policy.json` versionato nel repository
- [ ] Profili di dipendenze separati (prod / dev / opzionali) nel gestore di pacchetti
- [ ] Lockfile committato e usato come input dell'audit

**Per ogni release**

- [ ] Ambiente ricostruito dal lockfile, senza dipendenze di sviluppo
- [ ] SBOM CycloneDX (o SPDX) generato e archiviato con il tag
- [ ] SBOM dell'immagine container generato, se il container è il deliverable
- [ ] Report di compliance senza esiti `deny` né `unknown`
- [ ] Tutti gli esiti `review` coperti da eccezione approvata e non scaduta
- [ ] `THIRD-PARTY-NOTICES` aggiornato e incluso nell'artefatto distribuito
- [ ] Sorgenti dei componenti copyleft distribuiti disponibili (o written offer valida)
- [ ] Componenti che scaricano modelli/dataset a runtime verificati manualmente
- [ ] Binari nativi dentro le wheel identificati e le loro licenze documentate
- [ ] Artefatti conservati secondo il periodo di retention richiesto (10 anni per il CRA)

**Manutenzione continua**

- [ ] Gate di licenza attivo su ogni PR
- [ ] Ricontrollo schedulato settimanale sul branch principale
- [ ] Revisione trimestrale delle eccezioni in scadenza
- [ ] Aggiornamento periodico della tassonomia licenze nella policy

---

## Appendice A — Tabella di riferimento rapido

| SPDX ID | Categoria | Obbliga a pubblicare il sorgente? | Limita l'uso commerciale? |
|---|---|---|---|
| `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `Zlib` | permissiva | No | No |
| `Apache-2.0` | permissiva | No | No |
| `PSF-2.0`, `Python-2.0` | permissiva | No | No |
| `Unlicense`, `CC0-1.0` | public domain | No | No |
| `BSD-4-Clause` | permissiva (obsoleta) | No | No, ma incompatibile con GPL |
| `MPL-2.0`, `CDDL-1.x` | copyleft debole (per file) | Solo i file modificati | No |
| `EPL-2.0` | copyleft debole (per modulo) | Solo il modulo modificato | No |
| `LGPL-2.1-*`, `LGPL-3.0-*` | copyleft debole (per libreria) | Libreria + modifiche; sostituibilità | No |
| `GPL-2.0-*`, `GPL-3.0-*` | copyleft forte | **Sì**, alla distribuzione | No |
| `AGPL-3.0-*` | copyleft di rete | **Sì**, anche solo via rete | No |
| `OSL-3.0`, `RPL-1.5` | copyleft di rete | **Sì**, external deployment | No |
| `EUPL-1.2` | copyleft di rete | **Sì**, copre il making available | No |
| `SSPL-1.0` | source-available | **Sì**, l'intero stack di servizio | **Di fatto sì** |
| `BUSL-1.1` | source-available | No | **Sì**, fino alla Change Date |
| `Elastic-2.0` | source-available | No | **Sì**, vietato l'hosting gestito |
| `Commons-Clause` | addendum restrittivo | dipende dalla base | **Sì**, vietata la vendita |
| `CC-BY-NC-*` | non commerciale | No | **Sì** |
| `PolyForm-Noncommercial-1.0.0` | non commerciale | No | **Sì** |
| `CC-BY-ND-*` | no derivati | No | Sì, di fatto: vieta le modifiche |
| `JSON` | restrizione di campo d'uso | No | Ambigua e non verificabile |
| *nessuna* | proprietaria per default | — | **Sì: nessun diritto d'uso** |

## Appendice B — Glossario

**SBOM** — *Software Bill of Materials*: inventario machine-readable dei componenti di un prodotto software. Formati principali: CycloneDX (OWASP) e SPDX (Linux Foundation).

**PURL** — *Package URL*: identificatore canonico di un pacchetto, es. `pkg:pypi/requests@2.34.2`. È la chiave per correlare SBOM, vulnerabilità e licenze.

**Declared / Concluded license** — licenza dichiarata dall'autore nei metadati vs. licenza determinata da un revisore dopo ispezione del sorgente.

**Copyleft** — meccanismo per cui la licenza di un componente si propaga alle opere derivate. *Forte* se si estende all'intera opera, *debole* se resta confinato al componente o ai singoli file.

**SaaS loophole** — il fatto che il copyleft classico si attivi solo sulla distribuzione, permettendo di usare software GPL come servizio senza pubblicare nulla. AGPL, OSL, RPL, EUPL e SSPL la chiudono.

**Source-available** — codice sorgente consultabile ma con licenza che non soddisfa la *Open Source Definition* (tipicamente per restrizioni all'uso commerciale). BUSL, Elastic, SSPL.

**Change Date** — nella BUSL, la data dopo la quale una specifica versione diventa disponibile sotto una licenza open source (tipicamente Apache-2.0 o GPL).

**Corresponding Source** — nella GPL/AGPL, l'insieme completo del sorgente necessario a generare, installare ed eseguire l'opera, inclusi gli script di build.

**Written offer** — offerta scritta, valida almeno tre anni, di fornire il Corresponding Source: alternativa alla consegna diretta del sorgente prevista dalla GPL-2.0.

**Mera aggregazione** — combinazione di programmi indipendenti su uno stesso supporto o in una stessa immagine, che secondo la GPL non crea un'opera derivata.

**Clean room** — reimplementazione di una funzionalità da parte di sviluppatori che non hanno avuto accesso al codice originale, per evitare la derivazione.

---

## Fonti

- [PEP 639 – Improving License Clarity with Better Package Metadata](https://peps.python.org/pep-0639/)
- [Licensing examples and user scenarios — Python Packaging User Guide](https://packaging.python.org/en/latest/guides/licensing-examples-and-user-scenarios/)
- [Migrating to PEP 639 License Expressions — setuptools](https://setuptools.pypa.io/en/latest/userguide/license_migration.html)
- [pip-licenses su PyPI](https://pypi.org/project/pip-licenses/)
- [licensecheck su PyPI](https://pypi.org/project/licensecheck/)
- [CycloneDX Python SBOM generator](https://github.com/CycloneDX/cyclonedx-python)
- [scancode-toolkit su PyPI](https://pypi.org/project/scancode-toolkit/)
- [syft — Anchore](https://github.com/anchore/syft)
- [Various Licenses and Comments about Them — Free Software Foundation](https://www.gnu.org/licenses/license-list.html)
- [The Blue Oak Guide to Copyleft](https://blueoakcouncil.org/copyleft)
- [But ultimately, how copyleft is the EUPL? — Interoperable Europe (Commissione europea)](https://interoperable-europe.ec.europa.eu/collection/eupl/discussion/ultimately-how-copyleft-eupl)
- [European Union Public License 1.2 — SPDX](https://spdx.org/licenses/EUPL-1.2.html)
- [The Cyber Resilience Act Explained: Scope, Classes & Deadlines](https://www.cyberresilienceact.eu/explained.html)
- [Cyber Resilience Act — Commissione europea, Shaping Europe's digital future](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act)
- [EU CRA SBOM Requirements — Anchore](https://anchore.com/sbom/eu-cra/)
- [Open Source Licenses 101: The CDDL — FOSSA](https://fossa.com/blog/open-source-licenses-101-cddl-common-development-distribution-license/)
