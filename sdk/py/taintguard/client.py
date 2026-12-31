"""Fail-closed two-phase HTTP client for the TaintGuard Go policy sidecar."""

from __future__ import annotations

import http.client
import ipaddress
import json
import math
import ssl
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .quarantine import (
    QuarantineExtractorFn,
    QuarantineResult,
    quarantine_extract as _quarantine_extract,
    quarantine_extract_with_meta as _quarantine_extract_with_meta,
)
from .schema import StrictSchema


@dataclass(frozen=True)
class ModelInfo:
    """Model metadata attached to sidecar evaluation and receipt context."""

    name: str
    version: str

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "version": self.version}


class TaintGuardDeniedError(RuntimeError):
    """Raised when a tool call or declassification is denied or fails closed."""

    def __init__(
        self,
        message: str,
        *,
        rule_id: str,
        decision: str,
        prev_state: str | None = None,
        next_state: str | None = None,
        latency_ms: float | None = None,
        receipt: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.rule_id = rule_id
        self.decision = decision
        self.prev_state = prev_state
        self.next_state = next_state
        self.latency_ms = latency_ms
        self.receipt = receipt


def _is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _parse_sidecar_url(sidecar_url: str, allow_insecure_http: bool) -> tuple[str, str, int, str]:
    normalized = sidecar_url.rstrip("/")
    parsed = urlsplit(normalized)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(
            f"Unsupported sidecar URL scheme {parsed.scheme!r}; only 'http' and 'https' are allowed"
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Sidecar URL must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("Sidecar URL must not contain query parameters or fragments")

    host = parsed.hostname
    if not host:
        raise ValueError(f"Sidecar URL {sidecar_url!r} is missing a hostname")

    if scheme == "http" and not allow_insecure_http and not _is_loopback_host(host):
        raise ValueError(
            f"Refusing insecure http:// sidecar URL for non-loopback host {host!r}; "
            "use https:// or explicitly set allow_insecure_http=True"
        )

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in sidecar URL {sidecar_url!r}") from exc

    port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    base_path = parsed.path.rstrip("/")
    return scheme, host, port, base_path


class TaintGuard:
    """Fail-closed two-phase client wrapping AI agent tools against taintguardd."""

    def __init__(
        self,
        sidecar_url: str,
        tenant_id: str,
        session_id: str,
        model: ModelInfo | None = None,
        timeout_sec: float = 5.0,
        *,
        allow_insecure_http: bool = False,
        _receipts: list[dict[str, Any]] | None = None,
        _default_approval_token: dict[str, Any] | None = None,
    ) -> None:
        scheme, host, port, base_path = _parse_sidecar_url(sidecar_url, allow_insecure_http)
        if (
            isinstance(timeout_sec, bool)
            or not isinstance(timeout_sec, (int, float))
            or not math.isfinite(timeout_sec)
            or timeout_sec <= 0
        ):
            raise ValueError(
                f"timeout_sec must be a finite positive number, got {timeout_sec!r}"
            )
        self.sidecar_url = sidecar_url.rstrip("/")
        self.tenant_id = tenant_id
        self.session_id = session_id
        self.model = model if model is not None else ModelInfo(name="mock-llm", version="v0.1")
        self.timeout_sec = float(timeout_sec)
        self.allow_insecure_http = allow_insecure_http

        self._scheme = scheme
        self._host = host
        self._port = port
        self._base_path = base_path
        self._receipts: list[dict[str, Any]] = _receipts if _receipts is not None else []
        self._default_approval_token = _default_approval_token
        self._last_eval: dict[str, Any] | None = None

    def with_approval(self, token: Mapping[str, Any]) -> TaintGuard:
        """Return a scoped handle attaching token while sharing the session receipt log."""
        return TaintGuard(
            self.sidecar_url,
            self.tenant_id,
            self.session_id,
            model=self.model,
            timeout_sec=self.timeout_sec,
            allow_insecure_http=self.allow_insecure_http,
            _receipts=self._receipts,
            _default_approval_token=dict(token),
        )

    def get_receipts(self) -> list[dict[str, Any]]:
        """Return a copy of all AER-1 receipts collected by this session handle."""
        return list(self._receipts)

    def get_last_evaluation(self) -> dict[str, Any] | None:
        """Return the most recent /v1/evaluate response dictionary, if any."""
        return self._last_eval

    def _post_json(self, path: str, body: Mapping[str, Any]) -> dict[str, Any]:
        try:
            encoded = json.dumps(body, separators=(",", ":"), allow_nan=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise TaintGuardDeniedError(
                f"Failed to serialize request body for {path}: {exc}",
                rule_id="INVALID_REQUEST",
                decision="DENY",
            ) from exc

        conn: http.client.HTTPConnection
        if self._scheme == "https":
            tls_ctx = ssl.create_default_context()
            tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            # Python 3.12+ explicit TLS 1.2+ verified default context (CA + hostname verification enabled).
            conn = http.client.HTTPSConnection(  # nosemgrep: python.lang.security.audit.httpsconnection-detected.httpsconnection-detected
                self._host,
                self._port,
                timeout=self.timeout_sec,
                context=tls_ctx,
            )
        else:
            # Loopback-only unless caller explicitly opted in via allow_insecure_http=True.
            conn = http.client.HTTPConnection(
                self._host,
                self._port,
                timeout=self.timeout_sec,
            )

        try:
            conn.request(
                "POST",
                f"{self._base_path}{path}",
                body=encoded,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            resp = conn.getresponse()
            status = resp.status
            raw = resp.read()
        except (OSError, http.client.HTTPException, TimeoutError, ssl.SSLError) as exc:
            raise TaintGuardDeniedError(
                f"TaintGuard sidecar unreachable at {path}: {exc}",
                rule_id="SIDECAR_UNREACHABLE",
                decision="DENY",
            ) from exc
        finally:
            conn.close()

        if status != 200:
            detail = raw.decode("utf-8", errors="replace").strip()
            suffix = f": {detail}" if detail else ""
            raise TaintGuardDeniedError(
                f"TaintGuard sidecar returned HTTP {status} for {path}{suffix}",
                rule_id="SIDECAR_HTTP_ERROR",
                decision="DENY",
            )

        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TaintGuardDeniedError(
                f"Invalid JSON response from TaintGuard sidecar at {path}: {exc}",
                rule_id="INVALID_SIDECAR_RESPONSE",
                decision="DENY",
            ) from exc

        if not isinstance(parsed, dict):
            raise TaintGuardDeniedError(
                f"Malformed JSON response from TaintGuard sidecar at {path}: expected object",
                rule_id="INVALID_SIDECAR_RESPONSE",
                decision="DENY",
            )
        return parsed

    def evaluate(
        self,
        tool_name: str,
        args: Mapping[str, Any] | None = None,
        approval_token: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Phase 1: evaluate policy, advance taint monotonically, and burn nonce on ALLOW.

        HARD INVARIANT: Never sends ``effect_class`` on the wire; ``policy.yaml``
        in the Go sidecar is the sole authority.
        """
        token = approval_token if approval_token is not None else self._default_approval_token
        wire_payload: dict[str, Any] = {
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "tool_name": tool_name,
            "args": {} if args is None else dict(args),
            "model": self.model.to_dict(),
        }
        if token is not None:
            wire_payload["approval_token"] = dict(token)

        eval_resp = self._post_json("/v1/evaluate", wire_payload)
        if not isinstance(eval_resp.get("decision"), str) or not isinstance(
            eval_resp.get("rule_id"), str
        ):
            raise TaintGuardDeniedError(
                "Malformed /v1/evaluate response payload",
                rule_id="INVALID_SIDECAR_RESPONSE",
                decision="DENY",
            )

        self._last_eval = eval_resp
        receipt = eval_resp.get("receipt")
        if isinstance(receipt, dict):
            self._receipts.append(receipt)
        return eval_resp

    def commit(
        self,
        exec_ticket_id: str,
        status: str,
        output: Any = None,
        output_sha256: str | None = None,
    ) -> dict[str, Any]:
        """Phase 2: seal real post-tool output and finalize the signed AER-1 receipt."""
        payload: dict[str, Any] = {
            "exec_ticket_id": exec_ticket_id,
            "status": status,
        }
        if output_sha256 is not None:
            payload["output_sha256"] = output_sha256
        else:
            payload["output"] = {} if output is None else output

        commit_resp = self._post_json("/v1/commit", payload)
        if commit_resp.get("committed") is not True:
            raise TaintGuardDeniedError(
                "Sidecar failed to commit execution ticket",
                rule_id="COMMIT_FAILED",
                decision="DENY",
            )
        receipt = commit_resp.get("receipt")
        if isinstance(receipt, dict):
            self._receipts.append(receipt)
        return commit_resp

    def wrap_tool(
        self,
        name: str,
        fn: Callable[..., Any],
    ) -> Callable[..., Any]:
        """Wrap a single tool callable with fail-closed Phase-1 / Phase-2 enforcement."""
        if not callable(fn):
            raise TypeError(f"Tool {name!r} must be callable")

        def wrapped(
            args: Mapping[str, Any] | None = None,
            *,
            approval_token: Mapping[str, Any] | None = None,
        ) -> Any:
            eval_resp = self.evaluate(name, args, approval_token=approval_token)
            if eval_resp["decision"] != "ALLOW":
                raise TaintGuardDeniedError(
                    f"Tool {name!r} blocked: {eval_resp['decision']} ({eval_resp['rule_id']})",
                    rule_id=eval_resp["rule_id"],
                    decision=eval_resp["decision"],
                    prev_state=eval_resp.get("prev_state"),
                    next_state=eval_resp.get("next_state"),
                    latency_ms=eval_resp.get("latency_ms"),
                    receipt=eval_resp.get("receipt"),
                )

            ticket_id = eval_resp.get("exec_ticket_id")
            if not isinstance(ticket_id, str) or not ticket_id:
                raise TaintGuardDeniedError(
                    f"Tool {name!r} denied: missing exec_ticket_id on ALLOW response",
                    rule_id="MISSING_EXEC_TICKET",
                    decision="DENY",
                    prev_state=eval_resp.get("prev_state"),
                    next_state=eval_resp.get("next_state"),
                    latency_ms=eval_resp.get("latency_ms"),
                )

            call_args = {} if args is None else dict(args)
            try:
                result = fn(call_args)
            except Exception as tool_exc:
                try:
                    self.commit(ticket_id, "error", output={"error": str(tool_exc)})
                except Exception as commit_exc:
                    raise ExceptionGroup(
                        f"Tool {name!r} failed ({tool_exc}) and error /v1/commit audit failed ({commit_exc})",
                        [tool_exc, commit_exc],
                    ) from commit_exc
                raise

            self.commit(ticket_id, "ok", output=result)
            return result

        wrapped.__name__ = getattr(fn, "__name__", name)
        wrapped.__doc__ = getattr(fn, "__doc__", None)
        return wrapped

    def wrap_tools(
        self,
        tools_dict: Mapping[str, Callable[..., Any]],
    ) -> dict[str, Callable[..., Any]]:
        """Wrap a mapping of tool_name -> callable with fail-closed enforcement."""
        return {name: self.wrap_tool(name, fn) for name, fn in tools_dict.items()}

    def declassify(
        self,
        schema_fields: Sequence[Mapping[str, Any]],
        extracted_value: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Submit a validated strict-schema extraction to POST /v1/declassify."""
        resp = self._post_json(
            "/v1/declassify",
            {
                "tenant_id": self.tenant_id,
                "session_id": self.session_id,
                "model": self.model.to_dict(),
                "schema_fields": list(schema_fields),
                "extracted_value": dict(extracted_value),
            },
        )
        if not isinstance(resp.get("decision"), str) or not isinstance(resp.get("rule_id"), str):
            raise TaintGuardDeniedError(
                "Malformed /v1/declassify response payload",
                rule_id="INVALID_SIDECAR_RESPONSE",
                decision="DENY",
            )

        receipt = resp.get("receipt")
        if isinstance(receipt, dict):
            self._receipts.append(receipt)

        if resp["decision"] != "ALLOW":
            raise TaintGuardDeniedError(
                f"Declassification blocked: {resp['decision']} ({resp['rule_id']})",
                rule_id=resp["rule_id"],
                decision=resp["decision"],
                receipt=receipt if isinstance(receipt, dict) else None,
            )
        return resp

    def quarantine_extract_with_meta(
        self,
        untrusted_blob: str,
        strict_schema: StrictSchema,
        extractor_fn: QuarantineExtractorFn,
    ) -> QuarantineResult:
        """Zero-tool, zero-private-context quarantine extraction returning full metadata."""
        return _quarantine_extract_with_meta(untrusted_blob, strict_schema, extractor_fn, self)

    def quarantine_extract(
        self,
        untrusted_blob: str,
        strict_schema: StrictSchema,
        extractor_fn: QuarantineExtractorFn,
    ) -> dict[str, Any]:
        """Zero-tool, zero-private-context quarantine extraction gated by Shannon bit-budget."""
        return _quarantine_extract(untrusted_blob, strict_schema, extractor_fn, self)
