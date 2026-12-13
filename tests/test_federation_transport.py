"""Tests for federation HTTP transport endpoints."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from acgs_lite._meta import CONSTITUTIONAL_HASH
from acgs_lite.server import create_governance_app

_AUTH = {"Authorization": "Bearer expected-token"}


def _valid_payload() -> dict[str, object]:
    return {
        "entry_id": "entry-1",
        "agent_id": "agent-1",
        "action": "share audit event",
        "valid": True,
        "constitutional_hash": CONSTITUTIONAL_HASH,
        "timestamp": "2026-04-07T12:00:00+00:00",
    }


def test_audit_push_accepts_valid_body_when_federation_enabled(
    monkeypatch,
) -> None:
    monkeypatch.setenv("ACGS_FEDERATION_ENABLED", "true")
    monkeypatch.setenv("ACGS_FEDERATION_TOKEN", "expected-token")

    client = TestClient(create_governance_app(require_auth=False))

    response = client.post("/v1/federation/audit/push", json=_valid_payload(), headers=_AUTH)

    assert response.status_code == 200
    assert response.json() == {"status": "accepted"}


def test_audit_push_rejects_wrong_constitutional_hash(monkeypatch) -> None:
    monkeypatch.setenv("ACGS_FEDERATION_ENABLED", "true")
    monkeypatch.setenv("ACGS_FEDERATION_TOKEN", "expected-token")
    payload = _valid_payload()
    payload["constitutional_hash"] = "wrong-hash"

    client = TestClient(create_governance_app(require_auth=False))
    response = client.post("/v1/federation/audit/push", json=payload, headers=_AUTH)

    assert response.status_code == 422


@pytest.mark.parametrize("token", [None, "", "   "], ids=["unset", "empty", "whitespace"])
@pytest.mark.parametrize("headers", [{}, _AUTH, {"Authorization": "Bearer "}])
def test_blank_token_fails_closed_on_every_route(monkeypatch, token, headers) -> None:
    """A missing or blank secret must refuse requests, never serve them unauthenticated."""
    monkeypatch.setenv("ACGS_FEDERATION_ENABLED", "true")
    if token is None:
        monkeypatch.delenv("ACGS_FEDERATION_TOKEN", raising=False)
    else:
        monkeypatch.setenv("ACGS_FEDERATION_TOKEN", token)

    client = TestClient(create_governance_app(require_auth=False))
    responses = [
        client.get("/v1/federation/capabilities", headers=headers),
        client.post("/v1/federation/audit/push", json=_valid_payload(), headers=headers),
        client.post(
            "/v1/federation/policy/propose",
            json={"policy_id": "p-1", "rule_text": "r", "submitter": "s"},
            headers=headers,
        ),
    ]

    assert [r.status_code for r in responses] == [503, 503, 503]


def test_configured_token_serves_every_route(monkeypatch) -> None:
    monkeypatch.setenv("ACGS_FEDERATION_ENABLED", "true")
    monkeypatch.setenv("ACGS_FEDERATION_TOKEN", "expected-token")

    client = TestClient(create_governance_app(require_auth=False))

    assert client.get("/v1/federation/capabilities", headers=_AUTH).status_code == 200
    assert client.get("/v1/federation/capabilities").status_code == 401
    proposed = client.post(
        "/v1/federation/policy/propose",
        json={"policy_id": "p-1", "rule_text": "r", "submitter": "s"},
        headers=_AUTH,
    )
    assert proposed.status_code == 200
    assert proposed.json() == {"status": "queued", "policy_id": "p-1"}


def test_audit_push_rejects_wrong_bearer_token(monkeypatch) -> None:
    monkeypatch.setenv("ACGS_FEDERATION_ENABLED", "true")
    monkeypatch.setenv("ACGS_FEDERATION_TOKEN", "expected-token")

    client = TestClient(create_governance_app(require_auth=False))
    response = client.post(
        "/v1/federation/audit/push",
        json=_valid_payload(),
        headers={"Authorization": "Bearer wrong-token"},
    )

    assert response.status_code == 401


def test_router_not_mounted_when_federation_disabled(monkeypatch) -> None:
    monkeypatch.delenv("ACGS_FEDERATION_ENABLED", raising=False)
    monkeypatch.delenv("ACGS_FEDERATION_TOKEN", raising=False)

    client = TestClient(create_governance_app(require_auth=False))
    response = client.post("/v1/federation/audit/push", json=_valid_payload())

    assert response.status_code == 404
