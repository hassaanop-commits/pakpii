"""pakpii: detect and redact Pakistani personal identifiers (CNIC, NTN, passport, mobile, IBAN, vehicle plates).

    >>> from pakpii import detect, redact
    >>> text = "Mera CNIC 35202-8741563-5 hai, number 0321-4455667 par call karein"
    >>> [(f.entity, f.text) for f in detect(text)]
    [('PK_CNIC', '35202-8741563-5'), ('PK_MOBILE', '0321-4455667')]
    >>> redact(text)
    'Mera CNIC <PK_CNIC> hai, number <PK_MOBILE> par call karein'

Microsoft Presidio, the standard open-source PII engine for LLM and data
pipelines, ships recognizers for more than twenty countries but none for
Pakistan, and its phone recognizer is not set up for Pakistani numbers.
`pakpii` fills that gap two ways:

* standalone, standard library only: ``detect()`` and ``redact()``
* as Presidio recognizers: ``presidio_recognizers()`` returns PatternRecognizer
  objects to add to an AnalyzerEngine registry

Context words are matched in English, Roman Urdu and Urdu ("shanakhti card",
"شناختی کارڈ"), and Urdu digits are understood.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import asdict, dataclass
from typing import Callable, Dict, List, Optional, Sequence, Tuple

__version__ = "0.1.0"

_URDU_DIGITS = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")

# Presidio's defaults for context enhancement (LemmaContextAwareEnhancer)
CONTEXT_BOOST = 0.35
MIN_SCORE_WITH_CONTEXT = 0.4
CONTEXT_WINDOW = 5          # words before and after a match
DEFAULT_THRESHOLD = 0.5


# ---------------------------------------------------------------------------
# Validators
# ---------------------------------------------------------------------------

def _digits(s: str) -> str:
    return re.sub(r"\D", "", s.translate(_URDU_DIGITS))


def _not_degenerate(d: str) -> bool:
    """Reject placeholders: one repeated digit, or a straight ascending/descending run."""
    if len(set(d)) == 1:
        return False
    steps = {(int(b) - int(a)) % 10 for a, b in zip(d, d[1:])}
    return steps not in ({1}, {9})


def valid_cnic(s: str) -> bool:
    """13 digits, first digit 1-9 (region), not a placeholder. NADRA publishes no check digit."""
    d = _digits(s)
    return len(d) == 13 and d[0] != "0" and _not_degenerate(d)


def valid_ntn(s: str) -> bool:
    d = _digits(s)
    return len(d) == 8 and _not_degenerate(d)


def valid_mobile(s: str) -> bool:
    d = _digits(s)
    if d.startswith("0092"):
        d = d[4:]
    elif d.startswith("92") and len(d) == 12:
        d = d[2:]
    d = d.lstrip("0")
    return len(d) == 10 and d[0] == "3" and d[1] in "012345" and _not_degenerate(d[3:])


def valid_pk_iban(s: str) -> bool:
    """PKkk BBBB + 16 digits, ISO 13616 mod-97 check."""
    t = re.sub(r"[\s-]", "", s.translate(_URDU_DIGITS)).upper()
    if not re.fullmatch(r"PK\d{2}[A-Z]{4}\d{16}", t):
        return False
    moved = t[4:] + t[:4]
    num = "".join(str(int(c, 36)) for c in moved)
    return int(num) % 97 == 1


def valid_passport(s: str) -> bool:
    return bool(re.fullmatch(r"[A-Z]{2}\d{7}", s)) and _not_degenerate(s[2:])


def valid_plate(s: str) -> bool:
    """Upper-case letters, optional two-digit year, 1-4 digits: LEA-4521, LEC-18-4567, RIK 2291."""
    return bool(re.fullmatch(r"[A-Z]{2,3}[- ]?(?:\d{2}[- ])?\d{1,4}", s))


# ---------------------------------------------------------------------------
# Entity definitions
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EntityDef:
    entity: str
    patterns: Tuple[Tuple[str, str, float], ...]        # (name, regex, base score)
    context: Tuple[str, ...]
    validate: Callable[[str], bool]
    checksum: bool = False                               # a passing validator proves the value
    in_presidio: bool = True                             # False if Presidio already covers it


_D = r"[0-9۰-۹٠-٩]"
_B = r"(?<![0-9۰-۹٠-٩\w-])"
_E = r"(?![0-9۰-۹٠-٩\w])"
_0, _2, _3, _9, _05 = "[0۰٠]", "[2۲٢]", "[3۳٣]", "[9۹٩]", "[0-5۰-۵٠-٥]"     # literal digits in any script

ENTITIES: List[EntityDef] = [
    EntityDef(
        "PK_CNIC",
        (("CNIC (dashed)", _B + _D + r"{5}-" + _D + r"{7}-" + _D + _E, 0.5),
         ("CNIC (spaced)", _B + _D + r"{5} " + _D + r"{7} " + _D + _E, 0.3),
         ("CNIC (13 digits, weak)", _B + _D + r"{13}" + _E, 0.2)),
        ("cnic", "nic", "nicop", "snic", "id card", "identity card", "identity", "national id", "nadra",
         "shanakhti", "shanakhti card", "id card number", "شناختی", "شناختی کارڈ", "قومی شناختی", "کارڈ نمبر"),
        valid_cnic,
    ),
    EntityDef(
        "PK_NTN",
        (("NTN (dashed)", _B + _D + r"{7}-" + _D + _E, 0.3),),
        ("ntn", "national tax", "tax number", "fbr", "income tax", "ٹیکس", "این ٹی این"),
        valid_ntn,
    ),
    EntityDef(
        "PK_PASSPORT",
        (("Passport", r"(?<![\w-])[A-Z]{2}\d{7}(?![\w-])", 0.2),),
        ("passport", "passport no", "passport number", "پاسپورٹ"),
        valid_passport,
    ),
    EntityDef(
        "PK_MOBILE",
        (("Mobile", _B + r"(?:\+" + _9 + _2 + "|" + _0 + _0 + _9 + _2 + "|" + _9 + _2 + "|" + _0 + r")[\s-]?\(?" + _3 + _05 + _D
           + r"\)?[\s-]?" + _D + r"{3}[\s-]?" + _D + r"{4}" + _E, 0.6),),
        ("phone", "mobile", "cell", "contact", "whatsapp", "number", "call", "rabta", "فون", "موبائل", "نمبر", "رابطہ"),
        valid_mobile,
    ),
    EntityDef(
        "PK_IBAN",
        (("PK IBAN", r"(?<![\w])PK\d{2}[ -]?[A-Z]{4}(?:[ -]?\d{4}){4}(?!\w)", 0.5),),
        ("iban", "account", "bank", "transfer", "اکاؤنٹ", "بینک"),
        valid_pk_iban, checksum=True, in_presidio=False,
    ),
    EntityDef(
        "PK_VEHICLE_REGISTRATION",
        (("Plate", r"(?<![\w-])[A-Z]{2,3}[- ]?(?:\d{2}[- ])?\d{1,4}(?![\w-])", 0.15),),
        ("vehicle", "car", "bike", "motorcycle", "registration", "number plate", "reg no", "gari", "gaari",
         "گاڑی", "نمبر پلیٹ", "رجسٹریشن"),
        valid_plate,
    ),
]
_BY_NAME = {e.entity: e for e in ENTITIES}
_COMPILED = [(e, name, re.compile(rx), score) for e in ENTITIES for name, rx, score in e.patterns]


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    entity: str
    start: int
    end: int
    text: str
    score: float
    pattern: str
    context_word: Optional[str] = None


def _context_hit(text: str, start: int, end: int, words: Sequence[str]) -> Optional[str]:
    before = re.findall(r"\S+", text[:start])[-CONTEXT_WINDOW:]
    after = re.findall(r"\S+", text[end:])[:CONTEXT_WINDOW]
    window = " " + " ".join(before + after).lower() + " "
    window = re.sub(r"[^\w\s]", " ", window)
    window = re.sub(r"\s+", " ", window)
    for w in sorted(words, key=len, reverse=True):
        if f" {w} " in window:
            return w
    return None


def detect(text: str, entities: Optional[Sequence[str]] = None, threshold: float = DEFAULT_THRESHOLD) -> List[Finding]:
    """Find Pakistani identifiers in text. Scores follow Presidio's model: pattern score, then context boost."""
    wanted = set(entities) if entities else None
    found: List[Finding] = []
    for e, pname, rx, base in _COMPILED:
        if wanted and e.entity not in wanted:
            continue
        for m in rx.finditer(text):
            val = m.group(0)
            if not e.validate(val):
                continue
            score = 1.0 if e.checksum else base
            ctx = _context_hit(text, m.start(), m.end(), e.context)
            if ctx and not e.checksum:
                score = max(min(1.0, score + CONTEXT_BOOST), MIN_SCORE_WITH_CONTEXT)
            if score >= threshold:
                found.append(Finding(e.entity, m.start(), m.end(), val, round(score, 2), pname, ctx))
    # overlapping matches: keep the highest score, then the longest
    found.sort(key=lambda f: (-f.score, -(f.end - f.start), f.start))
    kept: List[Finding] = []
    for f in found:
        if all(f.end <= k.start or f.start >= k.end for k in kept):
            kept.append(f)
    return sorted(kept, key=lambda f: f.start)


def _mask(value: str) -> str:
    return re.sub(r"[0-9۰-۹٠-٩A-Za-z]", "*", value)


def redact(text: str, style: str = "tag", salt: str = "", **kwargs) -> str:
    """Replace findings. style: 'tag' -> <PK_CNIC>, 'mask' -> *****-*******-*, 'hash' -> <PK_CNIC:3f2a9c1e>."""
    out = text
    for f in sorted(detect(text, **kwargs), key=lambda f: -f.start):
        if style == "mask":
            rep = _mask(f.text)
        elif style == "hash":
            h = hashlib.sha256((salt + _digits(f.text) if f.entity != "PK_PASSPORT" else salt + f.text).encode()).hexdigest()
            rep = f"<{f.entity}:{h[:8]}>"
        else:
            rep = f"<{f.entity}>"
        out = out[:f.start] + rep + out[f.end:]
    return out


# ---------------------------------------------------------------------------
# Presidio adapter
# ---------------------------------------------------------------------------

def presidio_recognizers(supported_language: str = "en", include_iban: bool = False) -> list:
    """Presidio PatternRecognizer objects for the Pakistani entities.

    PK IBANs are already covered by Presidio's global IBAN_CODE recognizer, so PK_IBAN is left out
    unless ``include_iban=True``. Requires ``presidio-analyzer``.
    """
    from presidio_analyzer import Pattern, PatternRecognizer

    recognizers = []
    for e in ENTITIES:
        if not e.in_presidio and not include_iban:
            continue

        class _Recognizer(PatternRecognizer):
            COUNTRY_CODE = "pk"
            _validator = staticmethod(e.validate)
            _checksum = e.checksum

            def validate_result(self, pattern_text: str) -> Optional[bool]:
                ok = self._validator(pattern_text)
                if not ok:
                    return False
                return True if self._checksum else None   # None: keep the pattern score, let context decide

        _Recognizer.__name__ = "Pk" + "".join(w.title() for w in e.entity.split("_")[1:]) + "Recognizer"
        recognizers.append(_Recognizer(
            supported_entity=e.entity,
            patterns=[Pattern(name, rx, score) for name, rx, score in e.patterns],
            context=list(e.context),
            supported_language=supported_language,
            name=_Recognizer.__name__,
            global_regex_flags=re.DOTALL | re.MULTILINE,   # Presidio defaults to IGNORECASE; plates and passports are upper-case
        ))
    return recognizers


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _bench(path: str, threshold: float) -> Dict[str, Dict[str, float]]:
    rows = [json.loads(ln) for ln in open(path, encoding="utf-8") if ln.strip()]
    stats: Dict[str, List[int]] = {e.entity: [0, 0, 0] for e in ENTITIES}      # tp, fp, fn
    for r in rows:
        gold = {(s["entity"], s["text"]) for s in r["spans"]}
        pred = {(f.entity, f.text) for f in detect(r["text"], threshold=threshold)}
        for ent, _ in pred & gold:
            stats[ent][0] += 1
        for ent, _ in pred - gold:
            stats[ent][1] += 1
        for ent, _ in gold - pred:
            stats[ent][2] += 1
    out = {}
    tot = [0, 0, 0]
    for ent, (tp, fp, fn) in stats.items():
        tot = [tot[0] + tp, tot[1] + fp, tot[2] + fn]
        p = tp / (tp + fp) if tp + fp else 1.0
        r = tp / (tp + fn) if tp + fn else 1.0
        out[ent] = {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 3), "recall": round(r, 3)}
    tp, fp, fn = tot
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    out["ALL"] = {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 3), "recall": round(r, 3),
                  "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0}
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="pakpii", description="Detect and redact Pakistani personal identifiers.")
    ap.add_argument("text", nargs="*", help="text to scan (default: stdin)")
    ap.add_argument("--redact", choices=["tag", "mask", "hash"], help="print redacted text instead of findings")
    ap.add_argument("--salt", default="", help="salt for --redact hash")
    ap.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD)
    ap.add_argument("--bench", metavar="JSONL", help="score labelled rows {text, spans:[{entity, text}]}")
    ap.add_argument("--version", action="version", version=f"pakpii {__version__}")
    args = ap.parse_args(argv)
    if args.bench:
        res = _bench(args.bench, args.threshold)
        for ent, s in res.items():
            print(f"{ent:<26} P {s['precision']:.3f}  R {s['recall']:.3f}  (tp {s['tp']}, fp {s['fp']}, fn {s['fn']})")
        return 0
    text = " ".join(args.text) if args.text else sys.stdin.read()
    if args.redact:
        print(redact(text, style=args.redact, salt=args.salt, threshold=args.threshold))
        return 0
    findings = detect(text, threshold=args.threshold)
    for f in findings:
        print(json.dumps(asdict(f), ensure_ascii=False))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
