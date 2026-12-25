"""Zero-dependency client for Nova Chain & Agent Utility Suite (x402 v2).

Supports both:
- PayAI x402 v2 payments via ``PAYMENT-SIGNATURE`` (BSC ``eip155:56`` BEP20 USDT
  Permit2 primary, Base ``eip155:8453`` USDC EIP-3009 secondary).
- Direct BSC BEP20 USDT fallback via ``X-Payment-Tx`` (+ optional
  ``X-Payment-Log-Index`` and ``X-Payment-Invoice``).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from decimal import Decimal
import json
import re
from typing import Any, Callable, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

DEFAULT_BASE_URL = "https://zhaoyiming.top"
BSC_CHAIN_ID = 56
BSC_USDT_CONTRACT = "0x55d398326f99059ff775485246999027b3197955"
BSC_USDT_DECIMALS = 18
BASE_CHAIN_ID = 8453
BASE_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
BASE_USDC_DECIMALS = 6
MAX_ATTEST_BODY_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 15.0

_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_TX_HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_CALLDATA_RE = re.compile(r"^0x(?:[0-9a-fA-F]{2})*$")
_NON_NEG_INT_RE = re.compile(r"^\d+$")
_DECIMAL_STR_RE = re.compile(r"^\d+(?:\.\d+)?$")
_DEX_CHAINS = frozenset({"bsc", "base"})
_DEX_FACTORIES = frozenset({"pancakev2", "univ2"})
_CALLDATA_CHAINS = frozenset({"bsc", "base", "eth"})
MAX_CALLDATA_HEX_CHARS = 2 + (8 * 1024 * 2)  # 8 KiB binary calldata + 0x prefix
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

HttpTransport = Callable[
    [str, str, Mapping[str, str], bytes | None, float],
    tuple[int, Mapping[str, str], bytes],
]


class _NoRedirectHandler(HTTPRedirectHandler):
    """Refuse automatic redirects so payment headers are never forwarded."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


class ToolkitError(RuntimeError):
    """Raised on network, HTTP, or malformed-response failures."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class PaymentCredentials:
    """Optional payment proof headers attached to a single request."""

    payment_signature: str | None = None
    payment_tx: str | None = None
    payment_log_index: int | None = None
    payment_invoice: str | None = None

    def to_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.payment_signature is not None:
            sig = self.payment_signature.strip()
            if not sig:
                raise ValueError("payment_signature must not be empty")
            if _CTRL_RE.search(sig):
                raise ValueError("payment_signature contains invalid control characters")
            headers["PAYMENT-SIGNATURE"] = sig

        if self.payment_tx is not None:
            tx = validate_tx_hash(self.payment_tx)
            headers["X-Payment-Tx"] = tx

        if self.payment_log_index is not None:
            if (
                isinstance(self.payment_log_index, bool)
                or not isinstance(self.payment_log_index, int)
                or self.payment_log_index < 0
            ):
                raise ValueError("payment_log_index must be a non-negative integer")
            headers["X-Payment-Log-Index"] = str(self.payment_log_index)

        if self.payment_invoice is not None:
            inv = self.payment_invoice.strip()
            if not inv:
                raise ValueError("payment_invoice must not be empty")
            if _CTRL_RE.search(inv) or len(inv) > 128:
                raise ValueError("payment_invoice contains invalid characters or exceeds 128 chars")
            headers["X-Payment-Invoice"] = inv

        return headers


@dataclass(frozen=True)
class ApiResponse:
    """Structured response from an x402 endpoint."""

    ok: bool
    status_code: int
    data: Any
    payment_required: dict[str, Any] | None = None
    payment_response: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": self.ok,
            "status_code": self.status_code,
            "data": self.data,
        }
        if self.payment_required is not None:
            payload["payment_required"] = self.payment_required
        if self.payment_response is not None:
            payload["payment_response"] = self.payment_response
        return payload


def validate_base_url(base_url: str) -> str:
    """Validate base URL: HTTPS required except loopback hosts for local testing."""
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError("base_url must be a non-empty string")
    cleaned = base_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.username or parsed.password:
        raise ValueError("base_url must not contain credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("base_url must not contain query or fragment")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("base_url must include a host")
    if parsed.scheme == "https":
        return cleaned
    if parsed.scheme == "http" and host in _LOCAL_HOSTS:
        return cleaned
    raise ValueError("base_url must use https:// (http:// allowed only for localhost/127.0.0.1/::1)")


def validate_address(address: str, field_name: str = "address") -> str:
    if not isinstance(address, str):
        raise ValueError(f"{field_name} must be a string")
    cleaned = address.strip()
    if not _ADDRESS_RE.match(cleaned):
        raise ValueError(f"{field_name} must match 0x followed by 40 hex chars")
    return cleaned.lower()


def validate_tx_hash(tx_hash: str) -> str:
    if not isinstance(tx_hash, str):
        raise ValueError("tx_hash must be a string")
    cleaned = tx_hash.strip()
    if not _TX_HASH_RE.match(cleaned):
        raise ValueError("tx_hash must match 0x followed by 64 hex chars")
    return cleaned.lower()


def validate_decimal_amount(amount: str | Decimal, field_name: str = "min_amount") -> str:
    if isinstance(amount, (bool, float, int)):
        raise ValueError(f"{field_name} must be a decimal string or Decimal (not float/int/bool)")
    if isinstance(amount, Decimal):
        if not amount.is_finite() or amount <= 0:
            raise ValueError(f"{field_name} must be finite and positive")
        text = format(amount, "f")
    elif isinstance(amount, str):
        text = amount.strip()
    else:
        raise ValueError(f"{field_name} must be a decimal string or Decimal")
    if not _DECIMAL_STR_RE.match(text):
        raise ValueError(f"{field_name} must be a positive decimal number string")
    if Decimal(text) <= 0:
        raise ValueError(f"{field_name} must be greater than zero")
    return text


def validate_non_neg_int_str(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a non-negative integer string")
    cleaned = value.strip()
    if not _NON_NEG_INT_RE.match(cleaned):
        raise ValueError(f"{field_name} must contain digits only")
    return cleaned


def validate_calldata(data: str) -> str:
    if not isinstance(data, str):
        raise ValueError("data must be a hex string")
    cleaned = data.strip()
    if len(cleaned) > MAX_CALLDATA_HEX_CHARS:
        raise ValueError("data exceeds 8 KiB calldata limit")
    if not _CALLDATA_RE.match(cleaned):
        raise ValueError("data must match 0x followed by an even number of hex chars (no whitespace)")
    return cleaned.lower()


def decode_b64_json_header(value: str | None) -> dict[str, Any] | None:
    """Decode base64/base64url JSON from ``PAYMENT-REQUIRED`` or ``PAYMENT-RESPONSE``."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    padding = "=" * ((4 - len(text) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode((text + padding).encode("ascii"))
        parsed = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _lower_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {
        k.lower(): v
        for k, v in headers.items()
        if isinstance(k, str) and isinstance(v, str)
    }


def _default_http_transport(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes | None,
    timeout_seconds: float,
) -> tuple[int, Mapping[str, str], bytes]:
    req = Request(url, data=body, headers=dict(headers), method=method)
    opener = build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            status = int(resp.getcode())
            resp_headers = dict(resp.headers.items())
            data = resp.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as exc:
        status = int(exc.code)
        resp_headers = dict(exc.headers.items()) if exc.headers else {}
        data = exc.read(MAX_RESPONSE_BYTES + 1)
    except (URLError, TimeoutError, OSError) as exc:
        raise ToolkitError(f"network error contacting endpoint: {exc}") from exc

    if len(data) > MAX_RESPONSE_BYTES:
        raise ToolkitError(f"response exceeded {MAX_RESPONSE_BYTES} byte limit", status_code=status)
    return status, resp_headers, data


class NovaX402Client:
    """Minimal client for Nova Chain & Agent Utility Suite x402 v2 endpoints."""

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        *,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        transport: HttpTransport | None = None,
    ) -> None:
        self.base_url = validate_base_url(base_url)
        if isinstance(timeout_seconds, bool) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.timeout_seconds = float(timeout_seconds)
        self._transport = transport or _default_http_transport

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, str] | None = None,
        json_body: Any = None,
        max_body_bytes: int | None = None,
        payment: PaymentCredentials | None = None,
    ) -> ApiResponse:
        if not path.startswith("/"):
            raise ValueError("path must start with '/'")
        url = f"{self.base_url}{path}"
        if params:
            url = f"{url}?{urlencode(params)}"

        headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": "bsc-x402-toolkit/0.1.0",
        }
        body_bytes: bytes | None = None
        if json_body is not None:
            body_bytes = json.dumps(json_body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            if max_body_bytes is not None and len(body_bytes) > max_body_bytes:
                raise ValueError(
                    f"JSON request body is {len(body_bytes)} bytes; maximum is {max_body_bytes}"
                )
            headers["Content-Type"] = "application/json; charset=utf-8"

        if payment is not None:
            headers.update(payment.to_headers())

        status, resp_headers, raw = self._transport(
            method, url, headers, body_bytes, self.timeout_seconds
        )
        hdr = _lower_headers(resp_headers)

        parsed_body: Any
        if not raw:
            parsed_body = None
        else:
            try:
                parsed_body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ToolkitError(
                    f"endpoint returned non-JSON response (HTTP {status})",
                    status_code=status,
                ) from exc

        payment_required = decode_b64_json_header(hdr.get("payment-required"))
        payment_response = decode_b64_json_header(hdr.get("payment-response"))

        if status == 402:
            if payment_required is None and isinstance(parsed_body, dict):
                payment_required = parsed_body
            return ApiResponse(
                ok=False,
                status_code=402,
                data=parsed_body,
                payment_required=payment_required,
            )

        if 200 <= status < 300:
            return ApiResponse(
                ok=True,
                status_code=status,
                data=parsed_body,
                payment_response=payment_response,
            )

        err_msg = f"HTTP {status} from {path}"
        if isinstance(parsed_body, dict):
            err_field = parsed_body.get("error")
            if isinstance(err_field, dict) and isinstance(err_field.get("message"), str):
                err_msg = f"{err_msg}: {err_field['message']}"
            elif isinstance(err_field, str):
                err_msg = f"{err_msg}: {err_field}"
        raise ToolkitError(err_msg, status_code=status)

    # --- Free discovery routes ---

    def get_x402_manifest(self) -> ApiResponse:
        return self._request("GET", "/.well-known/x402")

    def get_health(self) -> ApiResponse:
        return self._request("GET", "/x402/health")

    def get_openapi(self) -> ApiResponse:
        return self._request("GET", "/x402/openapi.json")

    # --- Paid x402 v2 routes ---

    def bsc_token_preflight(
        self,
        address: str,
        *,
        payment: PaymentCredentials | None = None,
    ) -> ApiResponse:
        """Inspect BSC token bytecode, ERC20 metadata, proxy slot, risky selectors, and PancakeSwap V2 liquidity."""
        norm_addr = validate_address(address, "address")
        return self._request(
            "GET",
            "/x402/v1/bsc/token-preflight",
            params={"address": norm_addr},
            payment=payment,
        )

    def bsc_tx_verify(
        self,
        tx: str,
        *,
        recipient: str | None = None,
        token: str | None = None,
        min_amount: str | Decimal | None = None,
        payment: PaymentCredentials | None = None,
    ) -> ApiResponse:
        """Verify a BSC BEP20 Transfer receipt with confirmations and exact integer amount check."""
        params: dict[str, str] = {"tx": validate_tx_hash(tx)}
        if recipient is not None:
            params["recipient"] = validate_address(recipient, "recipient")
        if token is not None:
            params["token"] = validate_address(token, "token")
        if min_amount is not None:
            params["min_amount"] = validate_decimal_amount(min_amount, "min_amount")
        return self._request(
            "GET",
            "/x402/v1/bsc/tx-verify",
            params=params,
            payment=payment,
        )

    def attest_canonical(
        self,
        payload: Any,
        *,
        payment: PaymentCredentials | None = None,
    ) -> ApiResponse:
        """Compute RFC-8785 canonical JSON with SHA-256 & Keccak-256 digests and UTC attestation."""
        if not isinstance(payload, (dict, list, str, int, float, bool)) and payload is not None:
            raise ValueError("payload must be JSON-serializable")
        return self._request(
            "POST",
            "/x402/v1/attest/canonical",
            json_body=payload,
            max_body_bytes=MAX_ATTEST_BODY_BYTES,
            payment=payment,
        )

    def evm_wallet_profile(
        self,
        address: str,
        *,
        payment: PaymentCredentials | None = None,
    ) -> ApiResponse:
        """Fetch parallel wallet snapshot across BSC, ETH, Base, Polygon, and Arbitrum."""
        norm_addr = validate_address(address, "address")
        return self._request(
            "GET",
            "/x402/v1/evm/wallet-profile",
            params={"address": norm_addr},
            payment=payment,
        )

    def evm_dex_quote(
        self,
        token_in: str,
        token_out: str,
        *,
        chain: str = "bsc",
        pair_factory: str | None = None,
        amount_in: str | Decimal | None = None,
        amount_in_raw: str | None = None,
        payment: PaymentCredentials | None = None,
    ) -> ApiResponse:
        """Fetch live BSC/Base gas price and exact integer V2 DEX swap quote ($0.005)."""
        if amount_in is not None and amount_in_raw is not None:
            raise ValueError("provide either amount_in or amount_in_raw, not both")
        norm_chain = chain.strip().lower()
        if norm_chain not in _DEX_CHAINS:
            raise ValueError("chain must be 'bsc' or 'base'")
        params: dict[str, str] = {
            "chain": norm_chain,
            "token_in": validate_address(token_in, "token_in"),
            "token_out": validate_address(token_out, "token_out"),
        }
        if pair_factory is not None:
            norm_fac = pair_factory.strip().lower()
            if norm_fac not in _DEX_FACTORIES:
                raise ValueError("pair_factory must be 'pancakev2' or 'univ2'")
            params["pair_factory"] = norm_fac
        if amount_in is not None:
            params["amount_in"] = validate_decimal_amount(amount_in, "amount_in")
        if amount_in_raw is not None:
            params["amount_in_raw"] = validate_non_neg_int_str(amount_in_raw, "amount_in_raw")
        return self._request(
            "GET",
            "/x402/v1/evm/dex-quote",
            params=params,
            payment=payment,
        )

    def evm_calldata_preflight(
        self,
        chain: str,
        to: str,
        data: str,
        *,
        value_wei: str = "0",
        payment: PaymentCredentials | None = None,
    ) -> ApiResponse:
        """Decode EVM calldata and inspect Permit2/approval/upgrade risk flags ($0.005)."""
        norm_chain = chain.strip().lower()
        if norm_chain not in _CALLDATA_CHAINS:
            raise ValueError("chain must be 'bsc', 'base', or 'eth'")
        body = {
            "chain": norm_chain,
            "to": validate_address(to, "to"),
            "data": validate_calldata(data),
            "value_wei": validate_non_neg_int_str(value_wei, "value_wei"),
        }
        return self._request(
            "POST",
            "/x402/v1/evm/calldata-preflight",
            json_body=body,
            max_body_bytes=MAX_ATTEST_BODY_BYTES,
            payment=payment,
        )
