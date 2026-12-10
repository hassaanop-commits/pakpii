"""Reproducible synthetic benchmark for pakpii.

Every identifier is generated at random (fixed seed) and belongs to no one. Each sentence is labelled with
the spans that should be found; negatives are look-alikes that must NOT be flagged (ISBNs, order and
tracking numbers, invoice numbers, SKUs, flight numbers, landlines, dates, amounts).

    python benchmarks/corpus.py            # score pakpii on the corpus
    python benchmarks/corpus.py --dump     # print the corpus as JSONL
"""
import json
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pakpii  # noqa: E402

SEED = 2026
URDU = str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹")


def _digits(rng, n):
    while True:
        s = "".join(rng.choice("0123456789") for _ in range(n))
        if len(set(s)) > 2:
            return s


def cnic(rng, style):
    d = str(rng.randint(1, 7)) + _digits(rng, 12)
    return {"dash": f"{d[:5]}-{d[5:12]}-{d[12]}", "space": f"{d[:5]} {d[5:12]} {d[12]}", "bare": d}[style]


def ntn(rng):
    d = _digits(rng, 8)
    return f"{d[:7]}-{d[7]}"


def mobile(rng, style):
    n = "3" + rng.choice("012345") + str(rng.randint(0, 9)) + _digits(rng, 7)
    return {"local": f"0{n[:3]}-{n[3:]}", "plain": f"0{n}", "intl": f"+92 {n[:3]} {n[3:]}", "intl0": f"0092{n}"}[style]


def iban(rng):
    bank = rng.choice(["SCBL", "HABB", "MEZN", "UNIL", "ALFH", "MUCB", "BAHL"])
    acct = _digits(rng, 16)
    for ck in range(2, 99):
        cand = f"PK{ck:02d}{bank}{acct}"
        if pakpii.valid_pk_iban(cand):
            return cand
    raise AssertionError


def passport(rng):
    return "".join(rng.choice("ABCDEFGHJKLMNPRSTUVWXYZ") for _ in range(2)) + _digits(rng, 7)


def plate(rng):
    return rng.choice(["LE", "LEA", "LEB", "RIK", "IDB", "KHI", "BKS", "FDA", "MNA"]) + "-" + str(rng.randint(10, 9999))


POSITIVE = [
    ("PK_CNIC", lambda r: cnic(r, "dash"), [
        "My CNIC is {v}.", "Applicant CNIC: {v}", "Mera shanakhti card number {v} hai",
        "Please verify NIC {v} with NADRA", "میرا شناختی کارڈ نمبر {u} ہے", "ID card {v}, expiry 2031",
        "Customer {v} requested a refund", "{v}", "CNIC number {v} aur phone baad mein bhejta hoon"]),
    ("PK_CNIC", lambda r: cnic(r, "space"), ["CNIC {v}", "identity card no. {v}"]),
    ("PK_CNIC", lambda r: cnic(r, "bare"), ["CNIC {v}", "cnic number: {v}", "shanakhti card {v}",
                                            "قومی شناختی کارڈ {u}"]),
    ("PK_NTN", ntn, ["NTN {v}", "Our NTN is {v} (FBR)", "national tax number: {v}", "ٹیکس نمبر این ٹی این {u}"]),
    ("PK_MOBILE", lambda r: mobile(r, r.choice(["local", "plain", "intl", "intl0"])), [
        "Call me at {v}", "whatsapp {v} par bhej dein", "Contact: {v}", "{v} pe rabta karein",
        "موبائل نمبر {u}", "Rider ko {v} dein", "{v}"]),
    ("PK_IBAN", iban, ["IBAN {v}", "Transfer to {v} please", "account: {v}", "{v}"]),
    ("PK_PASSPORT", passport, ["Passport no {v}", "passport number: {v}", "پاسپورٹ نمبر {v}"]),
    ("PK_VEHICLE_REGISTRATION", plate, ["Car registration {v}", "gaari ka number {v} hai", "vehicle {v} was parked outside",
                                        "bike number plate {v}"]),
]

NEGATIVE = [
    lambda r: f"ISBN {_digits(r, 13)}",
    lambda r: f"Order #{_digits(r, 13)} has shipped",
    lambda r: f"Tracking id {_digits(r, 13)}",
    lambda r: f"Invoice {_digits(r, 7)}-{r.randint(1, 9)} total Rs {r.randint(1, 99)},{_digits(r, 3)}",
    lambda r: f"SKU {passport(r)} in stock",
    lambda r: f"Flight PK {r.randint(100, 999)} to Dubai",
    lambda r: f"Office landline 042-{_digits(r, 8)}",
    lambda r: f"Room ABC {r.randint(1, 99)}, floor 3",
    lambda r: f"Batch {r.randint(10000, 99999)}-{_digits(r, 7)}-{r.randint(0, 9)}X ready",
    lambda r: f"Meeting on 2026-{r.randint(1, 12):02d}-{r.randint(1, 28):02d} at 10:30",
    lambda r: f"Total amount 1,{_digits(r, 3)},{_digits(r, 3)} rupees",
    lambda r: f"Ref {_digits(r, 5)}-{_digits(r, 6)}-{r.randint(0, 9)} closed",
    lambda r: "Test CNIC 11111-1111111-1 (placeholder)",
    lambda r: "Sample phone 0300-1234567",
]


def corpus(n_pos: int = 8, n_neg: int = 25):
    rng = random.Random(SEED)
    rows = []
    for entity, gen, templates in POSITIVE:
        for t in templates:
            for _ in range(n_pos):
                v = gen(rng)
                u = v.translate(URDU)
                shown = u if "{u}" in t else v
                rows.append({"text": t.format(v=v, u=u), "spans": [{"entity": entity, "text": shown}]})
    for gen in NEGATIVE:
        for _ in range(n_neg):
            rows.append({"text": gen(rng), "spans": []})
    for _ in range(40):                       # mixed sentences with several identifiers
        c, m, i = cnic(rng, "dash"), mobile(rng, "local"), iban(rng)
        rows.append({"text": f"Naam Ali, CNIC {c}, mobile {m}, IBAN {i}. Order #{_digits(rng, 13)}.",
                     "spans": [{"entity": "PK_CNIC", "text": c}, {"entity": "PK_MOBILE", "text": m},
                               {"entity": "PK_IBAN", "text": i}]})
    return rows


def score(rows, threshold=pakpii.DEFAULT_THRESHOLD):
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        path = fh.name
    try:
        return pakpii._bench(path, threshold)
    finally:
        os.unlink(path)


if __name__ == "__main__":
    rows = corpus()
    if "--dump" in sys.argv:
        for r in rows:
            print(json.dumps(r, ensure_ascii=False))
        sys.exit(0)
    print(f"{len(rows)} sentences ({sum(1 for r in rows if not r['spans'])} negatives)")
    for ent, s in score(rows).items():
        print(f"{ent:<26} P {s['precision']:.3f}  R {s['recall']:.3f}  (tp {s['tp']}, fp {s['fp']}, fn {s['fn']})")
