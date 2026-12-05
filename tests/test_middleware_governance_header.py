"""X-Governance-Valid must report what validation found, not a constant.

Every assertion goes through the middleware call path (a real WSGI call or an
ASGI test client), never through the private validation helpers.
"""

from __future__ import annotations

import asyncio
import io
import logging
import sys
from typing import Any

import pytest

from acgs_lite import Constitution, Rule, Severity
from acgs_lite.errors import ConstitutionalViolationError
from acgs_lite.middleware import GovernanceASGIMiddleware, GovernanceWSGIMiddleware

HEADER = "X-Governance-Valid"


def _constitution() -> Constitution:
    return Constitution.from_rules(
        [
            Rule(
                id="BAN-SQL",
                text="No SQL",
                severity=Severity.CRITICAL,
                keywords=["drop table"],
            ),
        ]
    )


def _raise(*args: Any, **kwargs: Any) -> None:
    raise RuntimeError("engine down")


# ── WSGI ─────────────────────────────────────────────────────────────────────


def _wsgi_call(
    middleware: GovernanceWSGIMiddleware,
    method: str,
    body: bytes | None = None,
) -> dict[str, str]:
    captured: dict[str, str] = {}

    def start_response(status: str, headers: list[tuple[str, str]], *args: Any) -> None:
        captured.update(headers)

    environ: dict[str, Any] = {"REQUEST_METHOD": method, "PATH_INFO": "/api"}
    if body is not None:
        environ["CONTENT_LENGTH"] = str(len(body))
        environ["wsgi.input"] = io.BytesIO(body)
    middleware(environ, start_response)
    return captured


def _wsgi_middleware() -> GovernanceWSGIMiddleware:
    def app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"ok"]

    return GovernanceWSGIMiddleware(app, constitution=_constitution())


@pytest.mark.integration
class TestWSGIGovernanceValidHeader:
    def test_violating_body_is_reported_false(self) -> None:
        headers = _wsgi_call(_wsgi_middleware(), "POST", b'{"content": "drop table users"}')
        assert headers[HEADER] == "false"

    def test_clean_body_is_reported_true(self) -> None:
        headers = _wsgi_call(_wsgi_middleware(), "POST", b'{"content": "hello there"}')
        assert headers[HEADER] == "true"

    def test_request_without_body_is_unchecked(self) -> None:
        headers = _wsgi_call(_wsgi_middleware(), "GET")
        assert headers[HEADER] == "unchecked"

    def test_whitespace_body_is_unchecked(self) -> None:
        headers = _wsgi_call(_wsgi_middleware(), "POST", b"   ")
        assert headers[HEADER] == "unchecked"

    def test_validation_error_is_unchecked_and_logged(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        middleware = _wsgi_middleware()
        middleware.engine.validate = _raise  # type: ignore[method-assign]
        with caplog.at_level(logging.WARNING, logger="acgs_lite.middleware"):
            headers = _wsgi_call(middleware, "POST", b'{"content": "hello there"}')
        assert headers[HEADER] == "unchecked"
        assert any(record.levelno == logging.WARNING for record in caplog.records)

    def test_hash_header_still_present(self) -> None:
        headers = _wsgi_call(_wsgi_middleware(), "GET")
        assert headers["X-Governance-Hash"]


# ── ASGI ─────────────────────────────────────────────────────────────────────


def _asgi_client() -> tuple[Any, GovernanceASGIMiddleware]:
    pytest.importorskip("httpx")
    starlette_apps = pytest.importorskip("starlette.applications")
    starlette_responses = pytest.importorskip("starlette.responses")
    starlette_routing = pytest.importorskip("starlette.routing")
    starlette_testclient = pytest.importorskip("starlette.testclient")

    async def api(request: Any) -> Any:
        return starlette_responses.JSONResponse({"status": "ok"})

    inner = starlette_apps.Starlette(
        routes=[starlette_routing.Route("/api", api, methods=["GET", "POST"])]
    )
    middleware = GovernanceASGIMiddleware(inner, constitution=_constitution(), strict=False)
    return starlette_testclient.TestClient(middleware), middleware


@pytest.mark.integration
class TestASGIGovernanceValidHeader:
    def test_violating_body_is_reported_false(self) -> None:
        client, _ = _asgi_client()
        response = client.post("/api", json={"content": "drop table users"})
        assert response.headers[HEADER] == "false"

    def test_clean_body_is_reported_true(self) -> None:
        client, _ = _asgi_client()
        response = client.post("/api", json={"content": "hello there"})
        assert response.headers[HEADER] == "true"

    def test_get_is_unchecked(self) -> None:
        client, _ = _asgi_client()
        response = client.get("/api")
        assert response.headers[HEADER] == "unchecked"

    def test_post_without_body_is_unchecked(self) -> None:
        client, _ = _asgi_client()
        response = client.post("/api")
        assert response.headers[HEADER] == "unchecked"

    def test_validation_error_is_unchecked_and_logged(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        client, middleware = _asgi_client()
        middleware.engine.validate = _raise  # type: ignore[method-assign]
        with caplog.at_level(logging.WARNING, logger="acgs_lite.middleware"):
            response = client.post("/api", json={"content": "hello there"})
        assert response.headers[HEADER] == "unchecked"
        assert any(record.levelno == logging.WARNING for record in caplog.records)


# ── App-supplied governance headers ──────────────────────────────────────────
#
# The middleware owns X-Governance-Valid and X-Governance-Hash. A copy set by
# the wrapped app (or an upstream it proxies) must never reach the client:
# on responses the middleware vouches for, its own value replaces the app's;
# on responses it does not vouch for, the app's copy is stripped.

HASH_HEADER = "X-Governance-Hash"
VIOLATING = b'{"content": "drop table users"}'
CLEAN = b'{"content": "hello there"}'


def _values(headers: list[tuple[str, str]], name: str) -> list[str]:
    return [value for key, value in headers if key.lower() == name.lower()]


def _wsgi_call_list(
    middleware: GovernanceWSGIMiddleware,
    method: str,
    body: bytes | None = None,
    path: str = "/api",
) -> list[tuple[str, str]]:
    captured: list[tuple[str, str]] = []

    def start_response(status: str, headers: list[tuple[str, str]], *args: Any) -> None:
        captured[:] = list(headers)

    environ: dict[str, Any] = {"REQUEST_METHOD": method, "PATH_INFO": path}
    if body is not None:
        environ["CONTENT_LENGTH"] = str(len(body))
        environ["wsgi.input"] = io.BytesIO(body)
    middleware(environ, start_response)
    return captured


def _spoofing_wsgi_app(headers: list[tuple[str, str]]) -> Any:
    def app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
        start_response("200 OK", headers)
        return [b"ok"]

    return app


@pytest.mark.integration
class TestWSGIAppSuppliedGovernanceHeaders:
    @pytest.mark.parametrize(
        ("valid_name", "hash_name"),
        [("X-Governance-Valid", "X-Governance-Hash"), ("x-GOVERNANCE-valid", "X-GOVERNANCE-HASH")],
    )
    def test_app_header_is_replaced_on_violation(self, valid_name: str, hash_name: str) -> None:
        app = _spoofing_wsgi_app(
            [("Content-Type", "text/plain"), (valid_name, "true"), (hash_name, "spoofed")]
        )
        middleware = GovernanceWSGIMiddleware(app, constitution=_constitution())
        headers = _wsgi_call_list(middleware, "POST", VIOLATING)
        assert _values(headers, HEADER) == ["false"]
        assert _values(headers, HASH_HEADER) == [middleware.constitution.hash]
        assert _values(headers, "Content-Type") == ["text/plain"]

    def test_shared_header_list_is_not_mutated(self) -> None:
        shared: list[tuple[str, str]] = [("Content-Type", "text/plain")]
        snapshot = list(shared)
        middleware = GovernanceWSGIMiddleware(
            _spoofing_wsgi_app(shared), constitution=_constitution()
        )
        first = _wsgi_call_list(middleware, "POST", CLEAN)
        second = _wsgi_call_list(middleware, "POST", VIOLATING)
        assert _values(first, HEADER) == ["true"]
        assert _values(second, HEADER) == ["false"]
        assert len(_values(second, HASH_HEADER)) == 1
        assert shared == snapshot

    def test_exc_info_restart_carries_one_header(self) -> None:
        def app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
            start_response("200 OK", [("X-Governance-Valid", "true")])
            try:
                raise ValueError("boom")
            except ValueError:
                start_response(
                    "500 Internal Server Error",
                    [("X-Governance-Valid", "true")],
                    sys.exc_info(),
                )
            return [b"error"]

        middleware = GovernanceWSGIMiddleware(app, constitution=_constitution())
        headers = _wsgi_call_list(middleware, "POST", VIOLATING)
        assert _values(headers, HEADER) == ["false"]
        assert len(_values(headers, HASH_HEADER)) == 1

    def test_skipped_path_strips_app_header(self) -> None:
        app = _spoofing_wsgi_app(
            [("Content-Type", "text/plain"), ("X-Governance-Valid", "true"), (HASH_HEADER, "x")]
        )
        middleware = GovernanceWSGIMiddleware(app, constitution=_constitution())
        headers = _wsgi_call_list(middleware, "POST", VIOLATING, path="/health")
        assert _values(headers, HEADER) == []
        assert _values(headers, HASH_HEADER) == []
        assert _values(headers, "Content-Type") == ["text/plain"]


def _spoofing_asgi_app(valid_name: bytes, hash_name: bytes) -> Any:
    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            while True:
                message = await receive()
                if not message.get("more_body", False):
                    break
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (valid_name, b"true"),
                        (hash_name, b"spoofed"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": b'{"status": "ok"}'})

    return app


def _spoofed_asgi_client(
    valid_name: bytes = b"x-governance-valid",
    hash_name: bytes = b"x-governance-hash",
    **kwargs: Any,
) -> tuple[Any, GovernanceASGIMiddleware]:
    pytest.importorskip("httpx")
    starlette_testclient = pytest.importorskip("starlette.testclient")
    middleware = GovernanceASGIMiddleware(
        _spoofing_asgi_app(valid_name, hash_name), constitution=_constitution(), **kwargs
    )
    return starlette_testclient.TestClient(middleware), middleware


@pytest.mark.integration
class TestASGIAppSuppliedGovernanceHeaders:
    @pytest.mark.parametrize(
        ("valid_name", "hash_name"),
        [
            (b"x-governance-valid", b"x-governance-hash"),
            (b"X-Governance-Valid", b"X-GOVERNANCE-HASH"),
        ],
    )
    def test_app_header_is_replaced_on_violation(self, valid_name: bytes, hash_name: bytes) -> None:
        client, middleware = _spoofed_asgi_client(valid_name, hash_name)
        response = client.post("/api", content=VIOLATING)
        assert response.headers.get_list(HEADER) == ["false"]
        assert response.headers.get_list(HASH_HEADER) == [middleware.constitution.hash]
        assert response.headers.get_list("content-type") == ["application/json"]

    def test_app_header_is_replaced_on_get(self) -> None:
        client, middleware = _spoofed_asgi_client()
        response = client.get("/api")
        assert response.headers.get_list(HEADER) == ["unchecked"]
        assert response.headers.get_list(HASH_HEADER) == [middleware.constitution.hash]

    @pytest.mark.parametrize("method", ["GET", "POST"])
    def test_validate_responses_false_strips_app_header(self, method: str) -> None:
        client, _ = _spoofed_asgi_client(validate_responses=False)
        response = client.request(method, "/api", content=VIOLATING if method == "POST" else None)
        assert response.headers.get_list(HEADER) == []
        assert response.headers.get_list(HASH_HEADER) == []
        assert response.headers.get_list("content-type") == ["application/json"]

    def test_skipped_path_strips_app_header(self) -> None:
        client, _ = _spoofed_asgi_client()
        response = client.post("/health", content=VIOLATING)
        assert response.headers.get_list(HEADER) == []
        assert response.headers.get_list(HASH_HEADER) == []

    def test_strict_block_never_runs_app(self) -> None:
        pytest.importorskip("httpx")
        starlette_testclient = pytest.importorskip("starlette.testclient")
        calls: list[str] = []
        spoofing = _spoofing_asgi_app(b"x-governance-valid", b"x-governance-hash")

        async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            calls.append(scope["type"])
            await spoofing(scope, receive, send)

        middleware = GovernanceASGIMiddleware(app, constitution=_constitution(), strict=True)
        client = starlette_testclient.TestClient(middleware)
        with pytest.raises(ConstitutionalViolationError):
            client.post("/api", content=VIOLATING)
        assert calls == []

    @pytest.mark.parametrize("message_type", ["websocket.accept", "websocket.http.response.start"])
    def test_websocket_response_strips_app_header(self, message_type: str) -> None:
        async def ws_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            await send(
                {
                    "type": message_type,
                    "headers": [(b"X-Governance-Valid", b"true"), (b"x-other", b"1")],
                }
            )

        sent: list[dict[str, Any]] = []

        async def receive() -> dict[str, Any]:
            return {"type": "websocket.connect"}

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        middleware = GovernanceASGIMiddleware(ws_app, constitution=_constitution())
        asyncio.run(middleware({"type": "websocket", "path": "/ws"}, receive, send))
        assert [list(h) for h in sent[0]["headers"]] == [[b"x-other", b"1"]]
