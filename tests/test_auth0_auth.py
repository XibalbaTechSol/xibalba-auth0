"""Shared Auth0 verifier: the one implementation every product imports."""
from __future__ import annotations

import io
import json

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from xibalba_auth0 import Auth0Error, Auth0Verifier

TENANT = "dev-xibalba-solutions.us.auth0.com"


class _MockJWK:
    def __init__(self, key):
        self.key = key


class _MockJWKClient:
    def __init__(self, key):
        self._key = key

    def get_signing_key_from_jwt(self, token: str):
        return _MockJWK(self._key)


@pytest.fixture(scope="module")
def rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def _token(private_key, **overrides):
    claims = {
        "sub": "auth0|google-oauth2|123456789",
        "email": "testuser@xibalba.example",
        "name": "Test User",
        "exp": 9999999999,
        "iat": 1000000000,
        "iss": f"https://{TENANT}/",
        "aud": "test_client_id",
    }
    claims.update(overrides)
    return jwt.encode(claims, private_key, algorithm="RS256")


def _verifier(public_key, **kwargs):
    kwargs.setdefault("client_id", "test_client_id")
    return Auth0Verifier(TENANT, jwks_client=_MockJWKClient(public_key), **kwargs)


def test_defaults_are_the_shared_tenant():
    verifier = Auth0Verifier()
    assert verifier.domain == TENANT
    assert verifier.issuer == f"https://{TENANT}/"
    assert verifier.configured is True


def test_authorization_url_google_and_github_are_pkce_code_flow():
    verifier = Auth0Verifier(TENANT, client_id="test_client_id")
    common = dict(redirect_to="https://app.example/callback", nonce="n-1",
                  state="s-1", code_challenge="challenge-1")
    google_url = verifier.get_authorization_url("google", **common)
    assert f"https://{TENANT}/authorize" in google_url
    assert "connection=google-oauth2" in google_url
    assert "client_id=test_client_id" in google_url
    assert "response_type=code" in google_url
    assert "code_challenge_method=S256" in google_url

    github_url = verifier.get_authorization_url("github", **common)
    assert "connection=github" in github_url


def test_logout_url():
    verifier = Auth0Verifier(TENANT, client_id="test_client_id")
    url = verifier.get_logout_url("https://app.example/signed-out")
    assert url.startswith(f"https://{TENANT}/v2/logout?")
    assert "client_id=test_client_id" in url
    assert "returnTo=https%3A%2F%2Fapp.example%2Fsigned-out" in url


def test_authorization_url_requires_pkce_material():
    verifier = Auth0Verifier(TENANT, client_id="test_client_id")
    with pytest.raises(Auth0Error, match="requires state, nonce and PKCE"):
        verifier.get_authorization_url("google", redirect_to="https://app.example/callback")


def test_invalid_domain_rejected():
    with pytest.raises(ValueError, match="bare hostname"):
        Auth0Verifier("https://evil.example/phish")
    with pytest.raises(ValueError, match="bare hostname"):
        Auth0Verifier("")


def test_empty_and_oversized_token_rejected(rsa_keypair):
    _, public_key = rsa_keypair
    verifier = _verifier(public_key)
    with pytest.raises(Auth0Error, match="Missing access or ID token"):
        verifier.verify_token("")
    with pytest.raises(Auth0Error, match="maximum allowed size"):
        verifier.verify_token("a" * 17000)


def test_verify_token_accepts_client_and_userinfo_audiences(rsa_keypair):
    private_key, public_key = rsa_keypair
    verifier = _verifier(public_key)
    claims = verifier.verify_token(_token(private_key))
    assert claims["email"] == "testuser@xibalba.example"
    userinfo_aud = f"https://{TENANT}/userinfo"
    claims = verifier.verify_token(_token(private_key, aud=userinfo_aud))
    assert claims["sub"].startswith("auth0|")


def test_verify_token_accepts_configured_api_audience(rsa_keypair):
    private_key, public_key = rsa_keypair
    verifier = _verifier(public_key, audience="https://api.xibalba.example")
    claims = verifier.verify_token(_token(private_key, aud="https://api.xibalba.example"))
    assert claims["aud"] == "https://api.xibalba.example"


def test_verify_token_rejects_wrong_issuer_and_audience(rsa_keypair):
    private_key, public_key = rsa_keypair
    verifier = _verifier(public_key)
    with pytest.raises(Auth0Error):
        verifier.verify_token(_token(private_key, iss="https://dev-2acdt0dlqgi0pqcu.us.auth0.com/"))
    with pytest.raises(Auth0Error):
        verifier.verify_token(_token(private_key, aud="someone-elses-api"))


def test_verify_token_nonce_checked(rsa_keypair):
    private_key, public_key = rsa_keypair
    verifier = _verifier(public_key)
    token = _token(private_key, nonce="expected-nonce")
    assert verifier.verify_token(token, expected_nonce="expected-nonce")["nonce"] == "expected-nonce"
    with pytest.raises(Auth0Error, match="nonce mismatch"):
        verifier.verify_token(token, expected_nonce="other-nonce")


def test_exchange_code_returns_verified_claims(rsa_keypair, monkeypatch):
    private_key, public_key = rsa_keypair
    verifier = _verifier(public_key)
    id_token = _token(private_key, nonce="n-9")

    class _Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

    def fake_urlopen(req, timeout=None):
        assert req.full_url == f"https://{TENANT}/oauth/token"
        return _Response(json.dumps({"id_token": id_token}).encode())

    monkeypatch.setattr("xibalba_auth0.verifier.urllib.request.urlopen", fake_urlopen)
    claims = verifier.exchange_code(
        "code-123", redirect_uri="https://app.example/callback",
        code_verifier="verifier-123", expected_nonce="n-9")
    assert claims["email"] == "testuser@xibalba.example"
