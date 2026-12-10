# pakpii

**Detect and redact Pakistani personal identifiers: CNIC, NTN, passport, mobile, IBAN and vehicle plates.** Use it standalone with zero dependencies, or as recognizers for [Microsoft Presidio](https://github.com/microsoft/presidio).

Presidio is the standard open-source engine for finding and masking PII before text reaches an LLM, a log or a dataset. It ships recognizers for [more than twenty countries](https://presidio.dataprivacystack.org/supported_entities/), including India, Nigeria, the Philippines, Turkey and South Africa, but none for Pakistan. Its phone recognizer [defaults to US, GB, DE, FR, IL, IN, CA and BR](https://github.com/microsoft/presidio/blob/main/presidio-analyzer/presidio_analyzer/predefined_recognizers/generic/phone_recognizer.py). As a result, a support chat or a loan application from Pakistan passes through a stock Presidio setup with its CNIC numbers and mobiles intact. `pakpii` closes that gap.

```text
$ pakpii --redact tag "Mera CNIC 35202-8741563-5 hai, number 0321-4455667 par call karein"
Mera CNIC <PK_CNIC> hai, number <PK_MOBILE> par call karein

$ pakpii "میرا شناختی کارڈ نمبر ۳۵۲۰۲-۸۷۴۱۵۶۳-۵ ہے"
{"entity": "PK_CNIC", "start": 22, "end": 37, "text": "۳۵۲۰۲-۸۷۴۱۵۶۳-۵", "score": 0.85, "pattern": "CNIC (dashed)", "context_word": "شناختی کارڈ"}
```

## Entities

| Entity | Format | Validation | Base score → with context |
|---|---|---|---|
| `PK_CNIC` | `35202-8741563-5`, spaced, or 13 bare digits | 13 digits, first digit non-zero, rejects placeholders (`11111-1111111-1`, runs) | dashed 0.5 → 0.85, bare 0.2 → 0.55 |
| `PK_NTN` | `4417321-6` | 8 digits, rejects placeholders | 0.3 → 0.65 |
| `PK_PASSPORT` | `AB4482917` | 2 upper-case letters + 7 digits | 0.2 → 0.55 |
| `PK_MOBILE` | `0321-4455667`, `03214455667`, `+92 321 4455667`, `0092…` | operator prefix 30x–35x, rejects placeholders | 0.6 → 0.95 |
| `PK_IBAN` | `PK36SCBL0000001123456702` (spaces allowed) | ISO 13616 mod-97 checksum | 1.0 when the checksum passes |
| `PK_VEHICLE_REGISTRATION` | `LEA-4521`, `LEC-18-4567`, `RIK 2291` | upper-case letters + optional year + 1–4 digits | 0.15 → 0.5 |

Scoring follows Presidio's own model. Each pattern has a base score, a validator can reject a match or prove it, and a context word within 5 words raises the score by 0.35 (at least to 0.4). These are the defaults of Presidio's `LemmaContextAwareEnhancer`. Shapes that are common in ordinary text (13 digits, `AB1234567`, `ABC 12`) stay below the default threshold of 0.5 unless a context word is near.

Context words cover English, Roman Urdu and Urdu: *CNIC, NICOP, id card, NADRA, shanakhti card, شناختی کارڈ, قومی شناختی; NTN, FBR, ٹیکس; passport, پاسپورٹ; mobile, whatsapp, rabta, موبائل, رابطہ; gaari, number plate, گاڑی*. Urdu (`۰–۹`) and Arabic-Indic digits are matched everywhere.

## Results

**Synthetic corpus** ([`benchmarks/corpus.py`](benchmarks/corpus.py)): 686 sentences, of which 350 are look-alike negatives. The negatives include ISBNs, 13-digit order and tracking numbers, NTN-shaped invoice numbers, passport-shaped SKUs, flight numbers, landlines, dates, amounts and placeholders. Every identifier is randomly generated with a fixed seed. The result is precision 1.000 and recall 1.000 (416/416 found, 0 false positives). The templates were written alongside the rules, so treat this as a regression suite, not an independent score.

**Hand-written held-out set** ([`examples/heldout.jsonl`](examples/heldout.jsonl)): 30 messier sentences written after development and **not tuned on**. The result is precision 0.867 and recall 0.765 (13 found, 2 false positives, 4 misses):

| Case | Result |
|---|---|
| `Call (0333) 4982716` | found, but the span leaves out the opening `(` |
| `mob: 0300.4417729` | missed: dot separator |
| `rabta: 0312 4471 992` | missed: 4-4-3 grouping |
| `Passport#: bx4471928` | missed: lower-case passport number |
| `Order 4410293847561 for id card holder discount` | false CNIC: 13 digits next to the words "id card" |

To reproduce, run `python benchmarks/corpus.py` and `pakpii --bench examples/heldout.jsonl`.

## Install

```bash
pip install git+https://github.com/hassaanop-commits/pakpii.git              # standalone, no dependencies
pip install "pakpii[presidio] @ git+https://github.com/hassaanop-commits/pakpii.git"
```

Python ≥ 3.10.

## Usage

### Standalone

```python
from pakpii import detect, redact

detect("CNIC 35202-8741563-5, whatsapp +92 321 4455667")
# [Finding(entity='PK_CNIC', start=5, end=20, text='35202-8741563-5', score=0.85, pattern='CNIC (dashed)', context_word='cnic'),
#  Finding(entity='PK_MOBILE', ..., score=0.95, ..., context_word='whatsapp')]

redact(text)                              # 'CNIC <PK_CNIC>, whatsapp <PK_MOBILE>'
redact(text, style="mask")                # 'CNIC *****-*******-*, whatsapp +** *** *******'
redact(text, style="hash", salt=SECRET)   # 'CNIC <PK_CNIC:17ea50b1>, ...'  same person -> same token
detect(text, entities=["PK_CNIC"], threshold=0.3)
```

`style="hash"` makes a stable pseudonym from the digits only. `35202-8741563-5` and `3520287415635` get the same token, so you can still join or count records after redaction. Use a secret salt.

### With Presidio

```python
from presidio_analyzer import AnalyzerEngine
from pakpii import presidio_recognizers

analyzer = AnalyzerEngine()
for recognizer in presidio_recognizers():
    analyzer.registry.add_recognizer(recognizer)

analyzer.analyze(text="My CNIC is 3520287415635", language="en")
# [type: PK_CNIC, start: 11, end: 24, score: 0.55]  weak 13-digit pattern, lifted by the context word
```

This adds recognizers for `PK_CNIC`, `PK_NTN`, `PK_PASSPORT`, `PK_MOBILE` and `PK_VEHICLE_REGISTRATION`, which then work with `presidio-anonymizer` like any built-in entity. Pakistani IBANs are already caught by Presidio's global `IBAN_CODE` recognizer, so `PK_IBAN` is added only with `include_iban=True`. The recognizers use case-sensitive matching, because Presidio's default `IGNORECASE` would let words like *is 12* match the plate pattern. CI runs the adapter against a real `presidio-analyzer` install, including context enhancement through spaCy.

### CLI

```bash
pakpii "text"                       # JSON line per finding; exit 1 if anything was found
cat chats.txt | pakpii --redact mask
pakpii --redact hash --salt "$SALT" < export.csv > export.redacted.csv
pakpii --bench my_labelled.jsonl     # {text, spans:[{entity, text}]}
```

## Limits

- **CNICs have no public check digit.** NADRA does not publish one, so a CNIC-shaped number can only be judged by format and context, not proven. The same is true of NTNs, passports and mobiles. Only IBANs carry a real checksum.
- **Rule-based.** Names, addresses and free-text identifiers are out of scope. Pair it with Presidio's NER recognizers, or with [pata](https://github.com/hassaanop-commits/pata) for Pakistani addresses.
- **Missed mobile formats.** Dotted and unusual groupings are missed (see the held-out results). Landlines are deliberately not flagged.
- **Plates vary.** Vehicle plate formats differ by province and era. The pattern covers the common `ABC-1234` and `ABC-YY-1234` shapes and needs a context word.

## License

MIT
