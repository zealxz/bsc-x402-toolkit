#!/usr/bin/env python3
"""Standalone BSC BEP20 USDT receipt verifier (Python 3.10+ stdlib only).

Checks a BEP20 ``Transfer(address,address,uint256)`` log directly against
multiple public BNB Smart Chain (chainId 56) JSON-RPC endpoints using pure
integer arithmetic (18 decimals, zero float math).

Note: This standalone example verifies on-chain finality only. Production
paywall servers MUST also persist consumed ``(tx_hash, log_index)`` pairs in
a durable store (e.g. SQLite ``UNIQUE(tx_hash, log_index)``) to prevent replays.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from decimal import Decimal
import json
import re
import sys
from typing import Any, Callable, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

BSC_CHAIN_ID = 56
BSC_USDT_CONTRACT = "0x55d398326f99059ff775485246999027b3197955"
BSC_USDT_DECIMALS = 18
DEFAULT_RECIPIENT = "0x158ffce9b70365773501f47a849e8226afb08742"
DEFAULT_MIN_CONFIRMATIONS = 3
TRANSFER_TOPIC0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
DEFAULT_RPC_URLS: tuple[str, ...] = (
    "https://bsc-dataseed.binance.org/",
    "https://bsc-dataseed1.defibit.io/",
    "https://bsc-rpc.publicnode.com",
)
MAX_RPC_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_UINT256 = (1 << 256) - 1

_TX_HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_HEX_WORD_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_HEX_QTY_RE = re.compile(r"^0x[0-9a-fA-F]+$")
_DECIMAL_RE = re.compile(r"^\d+(?:\.\d+)?$")
_ZERO_PREFIX_24 = "0" * 24

RpcTransport = Callable[[str, Mapping[str, Any], float], Mapping[str, Any]]


@dataclass(frozen=True)
class ReceiptVerification:
    ok: bool
    code: str
    message: str
    tx_hash: str
    log_index: int | None = None
    contract: str | None = None
    from_address: str | None = None
    to_address: str | None = None
    amount_raw: int | None = None
    amount_formatted: str | None = None
    block_number: int | None = None
    confirmations: int | None = None
    rpc_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "code": self.code,
            "message": self.message,
            "tx_hash": self.tx_hash,
            "log_index": self.log_index,
            "contract": self.contract,
            "from_address": self.from_address,
            "to_address": self.to_address,
            "amount_raw": str(self.amount_raw) if self.amount_raw is not None else None,
            "amount_formatted": self.amount_formatted,
            "block_number": self.block_number,
            "confirmations": self.confirmations,
            "rpc_url": self.rpc_url,
        }


def _norm_tx(tx_hash: str) -> str:
    if not isinstance(tx_hash, str) or not _TX_HASH_RE.match(tx_hash.strip()):
        raise ValueError("tx_hash must match 0x + 64 hex chars")
    return tx_hash.strip().lower()


def _norm_addr(address: str) -> str:
    if not isinstance(address, str) or not _ADDRESS_RE.match(address.strip()):
        raise ValueError("address must match 0x + 40 hex chars")
    return address.strip().lower()


def _parse_hex_int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, str) or not _HEX_QTY_RE.match(value.strip()):
        raise ValueError(f"invalid hex quantity: {value!r}")
    return int(value.strip(), 16)


def _decode_topic_address(topic: Any) -> str | None:
    if not isinstance(topic, str):
        return None
    cleaned = topic.strip().lower()
    if not _HEX_WORD_RE.match(cleaned) or cleaned[2:26] != _ZERO_PREFIX_24:
        return None
    return "0x" + cleaned[26:]


def parse_token_amount(amount: str | Decimal, decimals: int = BSC_USDT_DECIMALS) -> int:
    """Convert decimal string/Decimal to raw integer base units (no floats)."""
    if isinstance(amount, (bool, float, int)):
        raise TypeError("amount must be a decimal string or Decimal, not float/int/bool")
    text = format(amount, "f") if isinstance(amount, Decimal) else str(amount).strip()
    if isinstance(amount, Decimal) and (not amount.is_finite() or amount < 0):
        raise ValueError("amount must be finite and non-negative")
    if not _DECIMAL_RE.match(text):
        raise ValueError(f"invalid decimal amount: {amount!r}")
    whole_s, frac_s = text.split(".", 1) if "." in text else (text, "")
    if len(frac_s) > decimals:
        raise ValueError(f"amount exceeds {decimals} fractional digits")
    raw = int(whole_s) * (10**decimals) + (int(frac_s.ljust(decimals, "0")) if decimals else 0)
    if raw > MAX_UINT256:
        raise ValueError("amount exceeds uint256")
    return raw


def format_token_amount(amount_raw: int, decimals: int = BSC_USDT_DECIMALS) -> str:
    whole, frac = divmod(amount_raw, 10**decimals)
    if frac == 0:
        return str(whole)
    return f"{whole}.{str(frac).zfill(decimals).rstrip('0')}"


def _default_rpc_transport(
    url: str, payload: Mapping[str, Any], timeout_seconds: float
) -> Mapping[str, Any]:
    req = Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "bsc-x402-toolkit/0.1.0",
        },
        method="POST",
    )
    try:
        with urlopen(req, timeout=timeout_seconds) as resp:
            raw = resp.read(MAX_RPC_RESPONSE_BYTES + 1)
    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"RPC request failed for {url}: {exc}") from exc
    if len(raw) > MAX_RPC_RESPONSE_BYTES:
        raise RuntimeError(f"RPC response exceeded limit for {url}")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, Mapping):
        raise RuntimeError(f"invalid RPC response from {url}")
    return data


def _rpc_call(
    transport: RpcTransport,
    url: str,
    req_id: int,
    method: str,
    params: list[Any],
    timeout_seconds: float,
) -> Any:
    resp = transport(
        url,
        {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
        timeout_seconds,
    )
    if resp.get("jsonrpc") != "2.0" or resp.get("error") is not None or "result" not in resp:
        raise RuntimeError(f"RPC error from {url} for {method}")
    return resp["result"]


def _fetch_receipt(
    tx_hash: str,
    rpc_urls: Sequence[str],
    transport: RpcTransport,
    timeout_seconds: float,
) -> tuple[Mapping[str, Any] | None, int | None, str | None]:
    last_null_url: str | None = None
    errors: list[str] = []
    for idx, url in enumerate(rpc_urls, start=1):
        try:
            chain_id = _parse_hex_int(
                _rpc_call(transport, url, idx * 10 + 1, "eth_chainId", [], timeout_seconds)
            )
            if chain_id != BSC_CHAIN_ID:
                raise RuntimeError(f"unexpected chainId {chain_id}")
            receipt = _rpc_call(
                transport,
                url,
                idx * 10 + 2,
                "eth_getTransactionReceipt",
                [tx_hash],
                timeout_seconds,
            )
            if receipt is None:
                last_null_url = url
                continue
            if not isinstance(receipt, Mapping):
                raise RuntimeError("malformed receipt object")
            latest_block = _parse_hex_int(
                _rpc_call(transport, url, idx * 10 + 3, "eth_blockNumber", [], timeout_seconds)
            )
            return receipt, latest_block, url
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{url}: {exc}")
    if last_null_url is not None:
        return None, None, last_null_url
    raise RuntimeError("all BSC RPC endpoints failed: " + "; ".join(errors))


def verify_bep20_usdt_receipt(
    tx_hash: str,
    *,
    recipient: str = DEFAULT_RECIPIENT,
    token_contract: str = BSC_USDT_CONTRACT,
    min_amount: str | Decimal = "0.01",
    min_confirmations: int = DEFAULT_MIN_CONFIRMATIONS,
    decimals: int = BSC_USDT_DECIMALS,
    log_index: int | None = None,
    rpc_urls: Sequence[str] = DEFAULT_RPC_URLS,
    timeout_seconds: float = 10.0,
    transport: RpcTransport | None = None,
) -> ReceiptVerification:
    """Verify a BSC BEP20 Transfer log directly from public JSON-RPC endpoints."""
    norm_tx = _norm_tx(tx_hash)
    norm_recipient = _norm_addr(recipient)
    norm_token = _norm_addr(token_contract)
    min_amount_raw = parse_token_amount(min_amount, decimals)
    if min_confirmations < 1:
        raise ValueError("min_confirmations must be >= 1")

    rpc_fn = transport or _default_rpc_transport
    try:
        receipt, latest_block, rpc_url = _fetch_receipt(norm_tx, rpc_urls, rpc_fn, timeout_seconds)
    except RuntimeError as exc:
        return ReceiptVerification(ok=False, code="RPC_UNAVAILABLE", message=str(exc), tx_hash=norm_tx)

    if receipt is None or latest_block is None:
        return ReceiptVerification(
            ok=False,
            code="TX_NOT_FOUND",
            message="transaction receipt not found on BSC",
            tx_hash=norm_tx,
            rpc_url=rpc_url,
        )

    receipt_tx_hash = receipt.get("transactionHash")
    if receipt_tx_hash is not None:
        try:
            if _norm_tx(receipt_tx_hash) != norm_tx:
                return ReceiptVerification(
                    ok=False,
                    code="MALFORMED_RECEIPT",
                    message="receipt transactionHash does not match requested tx_hash",
                    tx_hash=norm_tx,
                    rpc_url=rpc_url,
                )
        except ValueError:
            return ReceiptVerification(
                ok=False,
                code="MALFORMED_RECEIPT",
                message="receipt transactionHash is malformed",
                tx_hash=norm_tx,
                rpc_url=rpc_url,
            )

    status_raw = receipt.get("status")
    try:
        status = _parse_hex_int(status_raw)
        block_number = _parse_hex_int(receipt.get("blockNumber"))
    except ValueError:
        return ReceiptVerification(
            ok=False,
            code="MALFORMED_RECEIPT",
            message="receipt missing valid status or blockNumber",
            tx_hash=norm_tx,
            rpc_url=rpc_url,
        )

    if status != 1:
        return ReceiptVerification(
            ok=False,
            code="TX_REVERTED",
            message="transaction reverted on-chain (status != 0x1)",
            tx_hash=norm_tx,
            block_number=block_number,
            rpc_url=rpc_url,
        )

    confirmations = latest_block - block_number + 1
    if confirmations < min_confirmations:
        return ReceiptVerification(
            ok=False,
            code="INSUFFICIENT_CONFIRMATIONS",
            message=f"got {confirmations} confirmations; need at least {min_confirmations}",
            tx_hash=norm_tx,
            block_number=block_number,
            confirmations=confirmations,
            rpc_url=rpc_url,
        )

    logs = receipt.get("logs")
    if not isinstance(logs, list):
        return ReceiptVerification(
            ok=False,
            code="NO_MATCHING_TRANSFER",
            message="receipt contains no Transfer logs",
            tx_hash=norm_tx,
            block_number=block_number,
            confirmations=confirmations,
            rpc_url=rpc_url,
        )

    candidates: list[tuple[int, str, str, str, int]] = []
    for entry in logs:
        if not isinstance(entry, Mapping) or entry.get("removed") is True:
            continue
        if entry.get("transactionHash") is not None:
            try:
                if _norm_tx(entry["transactionHash"]) != norm_tx:
                    continue
            except ValueError:
                continue
        topics = entry.get("topics")
        if not isinstance(topics, list) or len(topics) != 3:
            continue
        if not isinstance(topics[0], str) or topics[0].strip().lower() != TRANSFER_TOPIC0:
            continue
        try:
            contract = _norm_addr(entry.get("address", ""))
            idx = _parse_hex_int(entry.get("logIndex"))
        except ValueError:
            continue
        if log_index is not None and idx != log_index:
            continue
        from_addr = _decode_topic_address(topics[1])
        to_addr = _decode_topic_address(topics[2])
        data = entry.get("data")
        if from_addr is None or to_addr is None or not isinstance(data, str):
            continue
        cleaned_data = data.strip().lower()
        if not _HEX_WORD_RE.match(cleaned_data):
            continue
        amount_raw = int(cleaned_data, 16)
        candidates.append((idx, contract, from_addr, to_addr, amount_raw))

    candidates.sort(key=lambda item: item[0])
    matching_token_recipient = [
        c for c in candidates if c[1] == norm_token and c[3] == norm_recipient
    ]
    if not matching_token_recipient:
        if any(c[1] != norm_token and c[3] == norm_recipient for c in candidates):
            code = "WRONG_TOKEN_CONTRACT"
            msg = "transfer to recipient used a different token contract"
        elif any(c[1] == norm_token and c[3] != norm_recipient for c in candidates):
            code = "WRONG_RECIPIENT"
            msg = "token transfer recipient did not match expected address"
        else:
            code = "NO_MATCHING_TRANSFER"
            msg = "no matching BEP20 Transfer log found"
        return ReceiptVerification(
            ok=False,
            code=code,
            message=msg,
            tx_hash=norm_tx,
            block_number=block_number,
            confirmations=confirmations,
            rpc_url=rpc_url,
        )

    best = max(matching_token_recipient, key=lambda item: item[4])
    idx, contract, from_addr, to_addr, amount_raw = best
    if amount_raw < min_amount_raw:
        return ReceiptVerification(
            ok=False,
            code="INSUFFICIENT_AMOUNT",
            message=(
                f"transfer amount {format_token_amount(amount_raw, decimals)} "
                f"is below required {format_token_amount(min_amount_raw, decimals)}"
            ),
            tx_hash=norm_tx,
            log_index=idx,
            contract=contract,
            from_address=from_addr,
            to_address=to_addr,
            amount_raw=amount_raw,
            amount_formatted=format_token_amount(amount_raw, decimals),
            block_number=block_number,
            confirmations=confirmations,
            rpc_url=rpc_url,
        )

    return ReceiptVerification(
        ok=True,
        code="VERIFIED",
        message="BEP20 Transfer verified on BSC",
        tx_hash=norm_tx,
        log_index=idx,
        contract=contract,
        from_address=from_addr,
        to_address=to_addr,
        amount_raw=amount_raw,
        amount_formatted=format_token_amount(amount_raw, decimals),
        block_number=block_number,
        confirmations=confirmations,
        rpc_url=rpc_url,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a BSC BEP20 USDT Transfer receipt.")
    parser.add_argument("--tx", required=True, help="BSC transaction hash (0x + 64 hex chars)")
    parser.add_argument("--recipient", default=DEFAULT_RECIPIENT, help="Expected recipient address")
    parser.add_argument("--token", default=BSC_USDT_CONTRACT, help="BEP20 token contract address")
    parser.add_argument("--min-amount", default="0.01", help="Minimum decimal amount (e.g. 0.02)")
    parser.add_argument("--min-confirmations", type=int, default=DEFAULT_MIN_CONFIRMATIONS)
    parser.add_argument("--log-index", type=int, default=None)
    args = parser.parse_args(argv)

    result = verify_bep20_usdt_receipt(
        args.tx,
        recipient=args.recipient,
        token_contract=args.token,
        min_amount=args.min_amount,
        min_confirmations=args.min_confirmations,
        log_index=args.log_index,
    )
    print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
