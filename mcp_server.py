#!/usr/bin/env python3
"""Lightweight stdio MCP server exposing Nova Chain & Agent Utility Suite (x402 v2).

Zero third-party dependencies (Python 3.10+ stdlib only). Speaks newline-delimited
JSON-RPC 2.0 over stdin/stdout (logs never go to stdout).

Environment variables (optional):
- ``NOVA_X402_BASE_URL``: Defaults to ``https://zhaoyiming.top``.
- ``NOVA_PAYMENT_SIGNATURE``: Default x402 v2 ``PAYMENT-SIGNATURE`` header value.
- ``NOVA_PAYMENT_TX``: Default direct BSC BEP20 USDT ``X-Payment-Tx`` hash.
- ``NOVA_PAYMENT_LOG_INDEX``: Optional integer log index for ``X-Payment-Tx``.
- ``NOVA_PAYMENT_INVOICE``: Optional invoice ID for ``X-Payment-Tx``.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Mapping, TextIO

from client import (
    DEFAULT_BASE_URL,
    MAX_ATTEST_BODY_BYTES,
    ApiResponse,
    NovaX402Client,
    PaymentCredentials,
    ToolkitError,
)

SERVER_NAME = "bsc-x402-toolkit"
SERVER_VERSION = "0.1.0"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
MAX_STDIN_LINE_BYTES = 64 * 1024

_PAYMENT_INPUT_PROPERTIES: dict[str, Any] = {
    "payment_signature": {
        "type": "string",
        "description": (
            "Optional base64 x402 v2 PAYMENT-SIGNATURE payload "
            "(BSC eip155:56 BEP20 USDT Permit2 or Base eip155:8453 USDC EIP-3009)."
        ),
    },
    "payment_tx": {
        "type": "string",
        "description": (
            "Optional direct BSC (chainId 56) BEP20 USDT transaction hash "
            "(0x + 64 hex chars) sent via X-Payment-Tx."
        ),
    },
    "payment_log_index": {
        "type": "integer",
        "minimum": 0,
        "description": "Optional BEP20 Transfer log index when using payment_tx.",
    },
    "payment_invoice": {
        "type": "string",
        "description": "Optional invoice ID when using payment_tx.",
    },
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "bsc_token_preflight",
        "description": (
            "Run a live BSC token/contract safety preflight ($0.02 via x402 v2 "
            "eip155:56 USDT or direct X-Payment-Tx). Returns bytecode check, ERC20 "
            "metadata, EIP-1967 proxy slot, privileged selector fingerprints, "
            "PancakeSwap V2 reserves, safety_score (0-100), and verdict. If unpaid, "
            "returns structured HTTP 402 payment requirements."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "address": {
                    "type": "string",
                    "description": "BSC token or contract address (0x + 40 hex chars).",
                },
                **_PAYMENT_INPUT_PROPERTIES,
            },
            "required": ["address"],
            "additionalProperties": False,
        },
    },
    {
        "name": "bsc_tx_verify",
        "description": (
            "Verify a BSC BEP20 Transfer receipt on-chain ($0.01 via x402 v2 or "
            "direct X-Payment-Tx). Checks status, confirmations, decoded logs, and "
            "exact integer token amount. If unpaid, returns HTTP 402 payment requirements."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tx": {
                    "type": "string",
                    "description": "BSC transaction hash (0x + 64 hex chars).",
                },
                "recipient": {
                    "type": "string",
                    "description": "Expected recipient EVM address (0x + 40 hex chars).",
                },
                "token": {
                    "type": "string",
                    "description": "Expected BEP20 token contract address (0x + 40 hex chars).",
                },
                "min_amount": {
                    "type": "string",
                    "description": "Minimum decimal token amount (string to avoid float drift, e.g. '0.01').",
                },
                **_PAYMENT_INPUT_PROPERTIES,
            },
            "required": ["tx"],
            "additionalProperties": False,
        },
    },
    {
        "name": "attest_canonical",
        "description": (
            "Generate RFC-8785 canonical JSON plus SHA-256 and Keccak-256 digests "
            "with a UTC attestation receipt ($0.01 via x402 v2 or direct X-Payment-Tx; "
            f"max JSON body {MAX_ATTEST_BODY_BYTES} bytes). If unpaid, returns HTTP 402 payment requirements."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "payload": {
                    "description": "Arbitrary JSON value to canonicalize and digest (max 16 KiB encoded).",
                },
                **_PAYMENT_INPUT_PROPERTIES,
            },
            "required": ["payload"],
            "additionalProperties": False,
        },
    },
    {
        "name": "evm_wallet_profile",
        "description": (
            "Fetch a parallel read-only wallet snapshot across BSC, Ethereum, Base, "
            "Polygon, and Arbitrum ($0.01 via x402 v2 or direct X-Payment-Tx): EOA vs "
            "contract, native balance, nonce, and USDT/USDC balances. If unpaid, "
            "returns HTTP 402 payment requirements."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "address": {
                    "type": "string",
                    "description": "EVM wallet address (0x + 40 hex chars).",
                },
                **_PAYMENT_INPUT_PROPERTIES,
            },
            "required": ["address"],
            "additionalProperties": False,
        },
    },
    {
        "name": "evm_dex_quote",
        "description": (
            "Get live BSC (PancakeSwap V2) or Base (Uniswap V2) gas price and exact "
            "integer constant-product swap quote from on-chain getReserves() ($0.005 "
            "via x402 v2 or direct X-Payment-Tx), including price_impact_bps. If unpaid, "
            "returns HTTP 402 payment requirements."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "chain": {
                    "type": "string",
                    "enum": ["bsc", "base"],
                    "description": "Target chain ('bsc' or 'base'; default 'bsc').",
                },
                "pair_factory": {
                    "type": "string",
                    "enum": ["pancakev2", "univ2"],
                    "description": "Optional V2 factory override ('pancakev2' on BSC, 'univ2' on Base).",
                },
                "token_in": {
                    "type": "string",
                    "description": "Input token address (0x + 40 hex chars).",
                },
                "token_out": {
                    "type": "string",
                    "description": "Output token address (0x + 40 hex chars).",
                },
                "amount_in": {
                    "type": "string",
                    "description": "Optional decimal input amount string (mutually exclusive with amount_in_raw).",
                },
                "amount_in_raw": {
                    "type": "string",
                    "description": "Optional raw integer input amount string (mutually exclusive with amount_in).",
                },
                **_PAYMENT_INPUT_PROPERTIES,
            },
            "required": ["token_in", "token_out"],
            "additionalProperties": False,
        },
    },
    {
        "name": "evm_calldata_preflight",
        "description": (
            "Pre-sign EVM calldata decoder and risk scanner across BSC, Base, and "
            "Ethereum ($0.005 via x402 v2 or direct X-Payment-Tx): selector decode, "
            "UNLIMITED_APPROVE, PERMIT2_APPROVE, SET_APPROVAL_FOR_ALL, EIP-2612 permit, "
            "upgrade/ownership flags, and target EIP-1967 proxy check. Max 8 KiB calldata."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "chain": {
                    "type": "string",
                    "enum": ["bsc", "base", "eth"],
                    "description": "Target chain ('bsc', 'base', or 'eth').",
                },
                "to": {
                    "type": "string",
                    "description": "Target contract address (0x + 40 hex chars).",
                },
                "data": {
                    "type": "string",
                    "description": "ABI-encoded calldata hex (0x + even hex chars, no whitespace, max 8 KiB).",
                },
                "value_wei": {
                    "type": "string",
                    "description": "Optional msg.value in wei as non-negative integer string (default '0').",
                },
                **_PAYMENT_INPUT_PROPERTIES,
            },
            "required": ["chain", "to", "data"],
            "additionalProperties": False,
        },
    },
]

_TOOL_NAMES = {tool["name"] for tool in TOOLS}


def _extract_payment(
    args: Mapping[str, Any],
    env: Mapping[str, str],
) -> PaymentCredentials | None:
    sig = args.get("payment_signature")
    if sig is None:
        sig = env.get("NOVA_PAYMENT_SIGNATURE") or None

    tx = args.get("payment_tx")
    if tx is None:
        tx = env.get("NOVA_PAYMENT_TX") or None

    log_idx = args.get("payment_log_index")
    if log_idx is None:
        raw_env_idx = env.get("NOVA_PAYMENT_LOG_INDEX", "").strip()
        if raw_env_idx:
            if not raw_env_idx.isdigit():
                raise ValueError("NOVA_PAYMENT_LOG_INDEX must be a non-negative integer")
            log_idx = int(raw_env_idx)

    inv = args.get("payment_invoice")
    if inv is None:
        inv = env.get("NOVA_PAYMENT_INVOICE") or None

    if sig is None and tx is None and log_idx is None and inv is None:
        return None
    return PaymentCredentials(
        payment_signature=sig,
        payment_tx=tx,
        payment_log_index=log_idx,
        payment_invoice=inv,
    )


def _format_tool_result(resp: ApiResponse) -> dict[str, Any]:
    body = resp.to_dict()
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(body, separators=(",", ":"), sort_keys=True),
            }
        ],
        "structuredContent": body,
        "isError": not resp.ok,
    }


def _format_tool_error(message: str) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": message}],
        "isError": True,
    }


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


class McpServer:
    """Stateless JSON-RPC 2.0 handler for the 6 Nova x402 v2 tools."""

    def __init__(
        self,
        client: NovaX402Client | None = None,
        *,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self._env = os.environ if env is None else env
        base_url = self._env.get("NOVA_X402_BASE_URL", DEFAULT_BASE_URL).strip() or DEFAULT_BASE_URL
        self.client = client if client is not None else NovaX402Client(base_url=base_url)

    def _call_tool(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        if name not in _TOOL_NAMES:
            raise KeyError(f"unknown tool: {name}")

        allowed_keys = set(next(t for t in TOOLS if t["name"] == name)["inputSchema"]["properties"])
        unexpected = sorted(k for k in arguments if k not in allowed_keys)
        if unexpected:
            raise ValueError(f"unexpected argument(s): {', '.join(unexpected)}")

        payment = _extract_payment(arguments, self._env)
        if name == "bsc_token_preflight":
            resp = self.client.bsc_token_preflight(arguments.get("address", ""), payment=payment)
        elif name == "bsc_tx_verify":
            resp = self.client.bsc_tx_verify(
                arguments.get("tx", ""),
                recipient=arguments.get("recipient"),
                token=arguments.get("token"),
                min_amount=arguments.get("min_amount"),
                payment=payment,
            )
        elif name == "attest_canonical":
            if "payload" not in arguments:
                raise ValueError("missing required argument: payload")
            resp = self.client.attest_canonical(arguments["payload"], payment=payment)
        elif name == "evm_wallet_profile":
            resp = self.client.evm_wallet_profile(arguments.get("address", ""), payment=payment)
        elif name == "evm_dex_quote":
            resp = self.client.evm_dex_quote(
                arguments.get("token_in", ""),
                arguments.get("token_out", ""),
                chain=arguments.get("chain", "bsc"),
                pair_factory=arguments.get("pair_factory"),
                amount_in=arguments.get("amount_in"),
                amount_in_raw=arguments.get("amount_in_raw"),
                payment=payment,
            )
        elif name == "evm_calldata_preflight":
            resp = self.client.evm_calldata_preflight(
                arguments.get("chain", ""),
                arguments.get("to", ""),
                arguments.get("data", ""),
                value_wei=arguments.get("value_wei", "0"),
                payment=payment,
            )
        else:  # pragma: no cover - guarded by _TOOL_NAMES
            raise KeyError(f"unknown tool: {name}")
        return _format_tool_result(resp)

    def handle_message(self, message: Any) -> dict[str, Any] | None:
        if not isinstance(message, Mapping):
            return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON object")
        if message.get("jsonrpc") != "2.0":
            return _jsonrpc_error(message.get("id"), -32600, "Invalid Request: jsonrpc must be '2.0'")

        method = message.get("method")
        if not isinstance(method, str) or not method:
            return _jsonrpc_error(message.get("id"), -32600, "Invalid Request: missing method")

        is_notification = "id" not in message
        req_id = message.get("id")
        params = message.get("params")
        if params is None:
            params = {}
        if not isinstance(params, Mapping):
            return None if is_notification else _jsonrpc_error(req_id, -32602, "Invalid params: expected object")

        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            client_version = params.get("protocolVersion")
            negotiated = (
                client_version
                if isinstance(client_version, str) and client_version in SUPPORTED_PROTOCOL_VERSIONS
                else DEFAULT_PROTOCOL_VERSION
            )
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            )

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": TOOLS})

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                return _jsonrpc_error(req_id, -32602, "Invalid params: tool name must be a non-empty string")
            if tool_name not in _TOOL_NAMES:
                return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")
            arguments = params.get("arguments", {})
            if not isinstance(arguments, Mapping):
                return _jsonrpc_error(req_id, -32602, "Invalid params: arguments must be an object")
            try:
                result = self._call_tool(tool_name, arguments)
            except ValueError as exc:
                return _jsonrpc_result(req_id, _format_tool_error(str(exc)))
            except ToolkitError as exc:
                return _jsonrpc_result(req_id, _format_tool_error(str(exc)))
            return _jsonrpc_result(req_id, result)

        return None if is_notification else _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    def serve_streams(self, stdin: TextIO, stdout: TextIO) -> int:
        while True:
            raw_line = stdin.readline(MAX_STDIN_LINE_BYTES + 1)
            if not raw_line:
                break
            if len(raw_line.encode("utf-8")) > MAX_STDIN_LINE_BYTES and not raw_line.endswith("\n"):
                # Drain remainder of oversized line so framing recovers cleanly.
                while True:
                    chunk = stdin.readline(MAX_STDIN_LINE_BYTES)
                    if not chunk or chunk.endswith("\n"):
                        break
                response = _jsonrpc_error(None, -32600, "Invalid Request: line exceeds 64 KiB limit")
                stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
                stdout.flush()
                continue
            line = raw_line.strip()
            if not line:
                continue
            if len(line.encode("utf-8")) > MAX_STDIN_LINE_BYTES:
                response = _jsonrpc_error(None, -32600, "Invalid Request: line exceeds 64 KiB limit")
                stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
                stdout.flush()
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                response = _jsonrpc_error(None, -32700, "Parse error: invalid JSON")
                stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
                stdout.flush()
                continue
            reply = self.handle_message(message)
            if reply is not None:
                stdout.write(json.dumps(reply, separators=(",", ":")) + "\n")
                stdout.flush()
        return 0


def main() -> int:
    server = McpServer()
    return server.serve_streams(sys.stdin, sys.stdout)


if __name__ == "__main__":
    raise SystemExit(main())
