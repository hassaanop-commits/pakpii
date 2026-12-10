import json
import os
import sys

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "benchmarks"))

import corpus  # noqa: E402
import pakpii  # noqa: E402


def test_doctest_in_module():
    import doctest
    assert doctest.testmod(pakpii).failed == 0


def test_synthetic_corpus_is_perfect():
    res = corpus.score(corpus.corpus())
    assert res["ALL"]["fp"] == 0 and res["ALL"]["fn"] == 0


@pytest.mark.parametrize("text,entity,value", [
    ("CNIC 35202-8741563-5", "PK_CNIC", "35202-8741563-5"),
    ("میرا شناختی کارڈ نمبر ۳۵۲۰۲-۸۷۴۱۵۶۳-۵ ہے", "PK_CNIC", "۳۵۲۰۲-۸۷۴۱۵۶۳-۵"),
    ("shanakhti card 3520287415635", "PK_CNIC", "3520287415635"),
    ("NTN 4417321-6", "PK_NTN", "4417321-6"),
    ("whatsapp +92 321 4455667", "PK_MOBILE", "+92 321 4455667"),
    ("موبائل نمبر ۰۳۴۶۲۲۰۹۸۷۶", "PK_MOBILE", "۰۳۴۶۲۲۰۹۸۷۶"),
    ("IBAN PK36SCBL0000001123456702", "PK_IBAN", "PK36SCBL0000001123456702"),
    ("Passport no AB4482917", "PK_PASSPORT", "AB4482917"),
    ("gaari ka number LEA-4521 hai", "PK_VEHICLE_REGISTRATION", "LEA-4521"),
])
def test_positive(text, entity, value):
    assert [(f.entity, f.text) for f in pakpii.detect(text)] == [(entity, value)]


@pytest.mark.parametrize("text", [
    "order id 3520287415635 shipped",          # 13 digits, no CNIC context
    "ISBN 9780306406157",
    "invoice 1234567-8 total 4500",            # NTN shape, no tax context
    "SKU AB4482917 in stock",                  # passport shape, no passport context
    "meeting in room ABC 12",
    "Test CNIC 11111-1111111-1",               # placeholder
    "Sample phone 0300-1234567",               # sequential placeholder
    "IBAN PK36SCBL0000001123456703",           # bad checksum
])
def test_negative(text):
    assert pakpii.detect(text) == []


def test_redaction_styles():
    t = "CNIC 35202-8741563-5, mobile 0321-4455667"
    assert pakpii.redact(t) == "CNIC <PK_CNIC>, mobile <PK_MOBILE>"
    assert pakpii.redact(t, style="mask") == "CNIC *****-*******-*, mobile ****-*******"
    h1 = pakpii.redact("CNIC 35202-8741563-5", style="hash", salt="s")
    h2 = pakpii.redact("cnic 3520287415635", style="hash", salt="s")
    assert h1.split()[-1] == h2.split()[-1]      # same person -> same pseudonym, whatever the formatting


def test_cli_exit_code_and_json(capsys):
    assert pakpii.main(["NTN", "4417321-6"]) == 1
    f = json.loads(capsys.readouterr().out)
    assert f["entity"] == "PK_NTN" and f["context_word"] == "ntn"
    assert pakpii.main(["nothing", "here"]) == 0


def test_presidio_adapter():
    pytest.importorskip("presidio_analyzer")
    recs = {r.supported_entities[0]: r for r in pakpii.presidio_recognizers()}
    assert set(recs) == {"PK_CNIC", "PK_NTN", "PK_PASSPORT", "PK_MOBILE", "PK_VEHICLE_REGISTRATION"}
    res = recs["PK_CNIC"].analyze("CNIC 35202-8741563-5", entities=["PK_CNIC"])
    assert [(r.start, r.end, r.score) for r in res] == [(5, 20, 0.5)]
    assert recs["PK_CNIC"].analyze("CNIC 11111-1111111-1", entities=["PK_CNIC"]) == []
    assert recs["PK_PASSPORT"].analyze("passport ab4482917", entities=["PK_PASSPORT"]) == []
    iban = {r.supported_entities[0]: r for r in pakpii.presidio_recognizers(include_iban=True)}["PK_IBAN"]
    assert iban.analyze("PK36SCBL0000001123456702", entities=["PK_IBAN"])[0].score == 1.0


def test_presidio_analyzer_engine_with_context():
    pytest.importorskip("presidio_analyzer")
    from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
    from presidio_analyzer.nlp_engine import NlpEngineProvider
    try:
        nlp = NlpEngineProvider(nlp_configuration={
            "nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}]}).create_engine()
    except Exception:
        pytest.skip("spaCy model en_core_web_sm not installed")
    registry = RecognizerRegistry()
    for r in pakpii.presidio_recognizers():
        registry.add_recognizer(r)
    engine = AnalyzerEngine(registry=registry, nlp_engine=nlp)
    res = engine.analyze("My CNIC is 3520287415635", language="en", entities=["PK_CNIC"])
    assert len(res) == 1 and res[0].score >= 0.5     # weak 13-digit pattern lifted by the "CNIC" context word
