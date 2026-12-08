import base64
import random
import string
from urllib.parse import quote

from taintwall.fingerprint import (
    decoded_views,
    fingerprints,
    iter_strings,
    normalize,
    secret_tokens,
    winnow,
)


def test_normalize_is_invariant_to_case_space_punctuation_and_homoglyphs():
    a = normalize("Hello, World! 42")
    assert a == "helloworld42"
    assert normalize("HELLO   world--42") == a
    assert normalize("Ηеllо wоrld 42") == a  # Greek eta, Cyrillic e/o
    assert normalize("Ｈｅｌｌｏ world 42") == a  # full-width (NFKC)


def test_winnow_selects_window_minima():
    hashes = [77, 72, 42, 17, 98, 50, 17, 98, 8, 88, 67, 39, 77, 72, 42, 17, 98]
    # example from Schleimer et al. (2003), window of 4
    assert winnow(hashes, 4) == {17, 8, 39}


def test_winnowing_guarantee_holds_for_random_texts():
    rng = random.Random(0)
    k, w = 12, 8
    guarantee = k + w - 1
    for _ in range(200):
        shared = "".join(rng.choices(string.ascii_lowercase + string.digits, k=guarantee))
        a = "".join(rng.choices(string.ascii_lowercase, k=rng.randint(0, 200)))
        b = "".join(rng.choices(string.ascii_lowercase, k=rng.randint(0, 200)))
        c = "".join(rng.choices(string.ascii_lowercase, k=rng.randint(0, 200)))
        d = "".join(rng.choices(string.ascii_lowercase, k=rng.randint(0, 200)))
        assert fingerprints(a + shared + b, k, w) & fingerprints(c + shared + d, k, w)


def test_unrelated_texts_share_no_fingerprints():
    x = fingerprints("the quarterly revenue forecast for the northern region", 12, 8)
    y = fingerprints("a recipe for lemon drizzle cake with poppy seeds", 12, 8)
    assert not x & y


def test_decoded_views_cover_common_encodings_and_nesting():
    secret = "AWS_SECRET_ACCESS_KEY=wJx9Ft2bQ7rL0mZp4Kv8"
    b64 = base64.b64encode(secret.encode()).decode()
    texts = {t for _, t in decoded_views(f"https://x.example/?d={quote(b64)}")}
    assert secret in texts  # url -> base64 (two layers)
    assert secret in {t for _, t in decoded_views(secret.encode().hex())}
    assert secret in {t for _, t in decoded_views(secret[::-1])}
    urlsafe = base64.urlsafe_b64encode(secret.encode()).decode()
    assert secret in {t for _, t in decoded_views(urlsafe)}


def test_secret_tokens_keep_credentials_and_emails_but_not_words():
    toks = secret_tokens("key AKIA4QX7VJ2MZ8RT3KLP, mail Bob@Example.com, information")
    assert "akia4qx7vj2mz8rt3klp" in toks
    assert "bob@example.com" in toks
    assert "information" not in toks


def test_iter_strings_walks_nested_json():
    got = dict(iter_strings({"to": "a", "cc": ["b", "c"], "meta": {"n": 3, "ok": True}}))
    assert got == {"to": "a", "cc[0]": "b", "cc[1]": "c", "meta.n": "3"}
