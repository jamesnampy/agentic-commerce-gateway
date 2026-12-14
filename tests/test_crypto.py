import json

import pytest

from acg.crypto import jws, sdjwt
from acg.crypto.b64 import b64d, b64e
from acg.crypto.jcs import CanonicalizationError, canonicalize
from acg.crypto.keys import KeyRing, SigningKey

KEY = SigningKey.generate("k1")
RING = KeyRing([KEY.public_jwk()])


def test_jcs_sorts_keys_and_rejects_floats():
    assert canonicalize({"b": 1, "a": {"d": 2, "c": [3]}}) == b'{"a":{"c":[3],"d":2},"b":1}'
    with pytest.raises(CanonicalizationError):
        canonicalize({"amount": 1.5})


def test_compact_roundtrip_and_tamper():
    tok = jws.sign_compact(b'{"x":1}', KEY)
    assert jws.verify_compact(tok, RING)[1] == b'{"x":1}'
    h, p, s = tok.split(".")
    forged_payload = b64e(b'{"x":2}')
    with pytest.raises(jws.JWSError):
        jws.verify_compact(f"{h}.{forged_payload}.{s}", RING)


def test_detached_roundtrip():
    payload = canonicalize({"id": "chk_1", "total": 100})
    detached = jws.detach(jws.sign_compact(payload, KEY))
    assert ".." in detached
    jws.verify_detached(detached, payload, RING)
    with pytest.raises(jws.JWSError):
        jws.verify_detached(detached, canonicalize({"id": "chk_1", "total": 1}), RING)


def test_unknown_kid_rejected():
    other = SigningKey.generate("k1")  # same kid, different key
    with pytest.raises(jws.JWSError) as e:
        jws.verify_compact(jws.sign_compact(b"{}", other), RING)
    assert e.value.code == "bad_signature"
    with pytest.raises(jws.JWSError) as e:
        jws.verify_compact(jws.sign_compact(b"{}", SigningKey.generate("k2")), RING)
    assert e.value.code == "unknown_key"


def test_sdjwt_roundtrip_and_tampered_disclosure():
    pres = sdjwt.issue([{"vct": "mandate.payment.1", "amount": 100}], KEY, "https://iss")
    assert sdjwt.verify(pres, RING).mandates == [{"vct": "mandate.payment.1", "amount": 100}]

    jwt, discs = sdjwt.split(pres)
    salt, value = json.loads(b64d(discs[0]))
    value["amount"] = 1
    forged = f"{jwt}~{b64e(json.dumps([salt, value]).encode())}~"
    with pytest.raises(sdjwt.SDJWTError) as e:
        sdjwt.verify(forged, RING)
    assert e.value.code == "invalid_credential"
