"""Mocked unit tests for client.py, mcp_server.py, and examples/verify_bep20_receipt.py."""

from __future__ import annotations

import base64
from decimal import Decimal
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "examples"))

import client as x402_client  # noqa: E402
import mcp_server  # noqa: E402
import verify_bep20_receipt as receipt_ex  # noqa: E402

SAMPLE_ADDR = "0x158ffce9b70365773501f47a849e8226afb08742"
OTHER_ADDR = "0x1111111111111111111111111111111111111111"
SAMPLE_TX = "0x" + "ab" * 32
USDT_ADDR = receipt_ex.BSC_USDT_CONTRACT
FAKE_TOKEN = "0x2222222222222222222222222222222222222222"


def _b64_json(obj: Mapping[str, Any]) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _pad_topic_addr(addr: str) -> str:
    return "0x" + ("0" * 24) + addr.lower()[2:]


def _encode_uint256(val: int) -> str:
    return "0x" + f"{val:064x}"


class FakeHttpTransport:
    def __init__(self, responses: list[tuple[int, dict[str, str], bytes]]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout_seconds: float,
    ) -> tuple[int, Mapping[str, str], bytes]:
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers),
                "body": body,
                "timeout": timeout_seconds,
            }
        )
        if not self.responses:
            raise AssertionError("unexpected HTTP call")
        return self.responses.pop(0)


class ClientTests(unittest.TestCase):
    def test_validate_base_url_rules(self) -> None:
        self.assertEqual(
            x402_client.validate_base_url("https://zhaoyiming.top/"),
            "https://zhaoyiming.top",
        )
        self.assertEqual(
            x402_client.validate_base_url("http://127.0.0.1:18910"),
            "http://127.0.0.1:18910",
        )
        self.assertEqual(
            x402_client.validate_base_url("http://localhost:8080/"),
            "http://localhost:8080",
        )
        with self.assertRaises(ValueError):
            x402_client.validate_base_url("http://example.com")
        with self.assertRaises(ValueError):
            x402_client.validate_base_url("https://user:pass@zhaoyiming.top")
        with self.assertRaises(ValueError):
            x402_client.validate_base_url("https://zhaoyiming.top?foo=bar")

    def test_input_validation(self) -> None:
        with self.assertRaises(ValueError):
            x402_client.validate_address("0x1234")
        with self.assertRaises(ValueError):
            x402_client.validate_tx_hash("0x" + "zz" * 32)
        with self.assertRaises(ValueError):
            x402_client.validate_decimal_amount(0.01)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            x402_client.validate_decimal_amount("0")
        self.assertEqual(x402_client.validate_decimal_amount(Decimal("0.02")), "0.02")

        with self.assertRaises(ValueError):
            x402_client.PaymentCredentials(payment_signature="abc\r\nX-Evil: 1").to_headers()
        with self.assertRaises(ValueError):
            x402_client.PaymentCredentials(payment_log_index=True).to_headers()  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            x402_client.PaymentCredentials(payment_invoice="ok\nbad").to_headers()

    def test_402_parses_payment_required_header(self) -> None:
        req_terms = {
            "x402Version": 2,
            "accepts": [
                {
                    "scheme": "exact",
                    "network": "eip155:56",
                    "asset": USDT_ADDR,
                    "amount": "20000000000000000",
                    "payTo": SAMPLE_ADDR,
                }
            ],
        }
        transport = FakeHttpTransport(
            [
                (
                    402,
                    {"PAYMENT-REQUIRED": _b64_json(req_terms)},
                    json.dumps({"error": "payment_required"}).encode("utf-8"),
                )
            ]
        )
        cli = x402_client.NovaX402Client(transport=transport)
        resp = cli.bsc_token_preflight("0x" + USDT_ADDR[2:].upper())
        self.assertFalse(resp.ok)
        self.assertEqual(resp.status_code, 402)
        self.assertEqual(resp.payment_required, req_terms)
        self.assertIn(f"address={USDT_ADDR}", transport.calls[0]["url"])

    def test_402_falls_back_to_json_body(self) -> None:
        body = {"error": {"code": "PAYMENT_REQUIRED"}, "payment": {"chain_id": 56}}
        transport = FakeHttpTransport([(402, {}, json.dumps(body).encode("utf-8"))])
        cli = x402_client.NovaX402Client(transport=transport)
        resp = cli.evm_wallet_profile(SAMPLE_ADDR)
        self.assertEqual(resp.status_code, 402)
        self.assertEqual(resp.payment_required, body)

    def test_paid_routes_send_headers_and_decode_payment_response(self) -> None:
        settlement = {"success": True, "network": "eip155:56", "transaction": SAMPLE_TX}
        transport = FakeHttpTransport(
            [
                (
                    200,
                    {"PAYMENT-RESPONSE": _b64_json(settlement)},
                    json.dumps({"verified": True}).encode("utf-8"),
                ),
                (200, {}, json.dumps({"sha256": "deadbeef"}).encode("utf-8")),
            ]
        )
        cli = x402_client.NovaX402Client(transport=transport)
        r1 = cli.bsc_tx_verify(
            SAMPLE_TX,
            recipient=SAMPLE_ADDR,
            token=USDT_ADDR,
            min_amount="0.01",
            payment=x402_client.PaymentCredentials(
                payment_signature="sig-base64",
                payment_tx=SAMPLE_TX,
                payment_log_index=2,
                payment_invoice="inv_123",
            ),
        )
        self.assertTrue(r1.ok)
        self.assertEqual(r1.payment_response, settlement)
        h1 = transport.calls[0]["headers"]
        self.assertEqual(h1["PAYMENT-SIGNATURE"], "sig-base64")
        self.assertEqual(h1["X-Payment-Tx"], SAMPLE_TX)
        self.assertEqual(h1["X-Payment-Log-Index"], "2")
        self.assertEqual(h1["X-Payment-Invoice"], "inv_123")
        self.assertIn("min_amount=0.01", transport.calls[0]["url"])

        r2 = cli.attest_canonical(
            {"b": 1, "a": 2},
            payment=x402_client.PaymentCredentials(payment_tx=SAMPLE_TX),
        )
        self.assertTrue(r2.ok)
        self.assertEqual(transport.calls[1]["method"], "POST")
        self.assertEqual(json.loads(transport.calls[1]["body"].decode("utf-8")), {"b": 1, "a": 2})

    def test_attest_canonical_rejects_oversized_body(self) -> None:
        transport = FakeHttpTransport([])
        cli = x402_client.NovaX402Client(transport=transport)
        with self.assertRaises(ValueError):
            cli.attest_canonical({"blob": "x" * (x402_client.MAX_ATTEST_BODY_BYTES + 10)})

    def test_http_errors_and_bad_json(self) -> None:
        transport = FakeHttpTransport(
            [
                (502, {}, b"not-json"),
                (500, {}, json.dumps({"error": {"message": "rpc timeout"}}).encode("utf-8")),
            ]
        )
        cli = x402_client.NovaX402Client(transport=transport)
        with self.assertRaises(x402_client.ToolkitError) as ctx1:
            cli.get_health()
        self.assertEqual(ctx1.exception.status_code, 502)
        with self.assertRaises(x402_client.ToolkitError) as ctx2:
            cli.get_x402_manifest()
        self.assertIn("rpc timeout", str(ctx2.exception))


class McpServerTests(unittest.TestCase):
    def _make_server(
        self,
        responses: list[tuple[int, dict[str, str], bytes]],
        env: dict[str, str] | None = None,
    ) -> tuple[mcp_server.McpServer, FakeHttpTransport]:
        transport = FakeHttpTransport(responses)
        cli = x402_client.NovaX402Client(transport=transport)
        srv = mcp_server.McpServer(client=cli, env=env or {})
        return srv, transport

    def test_initialize_ping_and_tools_list(self) -> None:
        srv, _ = self._make_server([])
        init = srv.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}
        )
        assert init is not None
        self.assertEqual(init["result"]["protocolVersion"], "2025-03-26")
        self.assertIsNone(
            srv.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        ping = srv.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        assert ping is not None
        self.assertEqual(ping["result"], {})

        tools_resp = srv.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        assert tools_resp is not None
        names = [t["name"] for t in tools_resp["result"]["tools"]]
        self.assertEqual(
            names,
            [
                "bsc_token_preflight",
                "bsc_tx_verify",
                "attest_canonical",
                "evm_wallet_profile",
                "evm_dex_quote",
                "evm_calldata_preflight",
            ],
        )

    def test_tools_call_all_four_and_env_secret_not_leaked(self) -> None:
        secret_sig = "secret-payment-signature-token"
        srv, transport = self._make_server(
            [
                (402, {}, json.dumps({"payment": {"network": "eip155:56"}}).encode("utf-8")),
                (200, {}, json.dumps({"ok": True}).encode("utf-8")),
                (200, {}, json.dumps({"sha256": "abc"}).encode("utf-8")),
                (200, {}, json.dumps({"chains": 5}).encode("utf-8")),
            ],
            env={"NOVA_PAYMENT_SIGNATURE": secret_sig},
        )
        c1 = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "bsc_token_preflight", "arguments": {"address": USDT_ADDR}},
            }
        )
        assert c1 is not None
        self.assertTrue(c1["result"]["isError"])
        self.assertEqual(c1["result"]["structuredContent"]["status_code"], 402)
        self.assertNotIn(secret_sig, json.dumps(c1))
        self.assertEqual(transport.calls[0]["headers"]["PAYMENT-SIGNATURE"], secret_sig)

        c2 = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "bsc_tx_verify",
                    "arguments": {"tx": SAMPLE_TX, "recipient": SAMPLE_ADDR, "min_amount": "0.01"},
                },
            }
        )
        assert c2 is not None
        self.assertFalse(c2["result"]["isError"])

        c3 = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "attest_canonical", "arguments": {"payload": {"hello": "world"}}},
            }
        )
        assert c3 is not None
        self.assertFalse(c3["result"]["isError"])

        c4 = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {"name": "evm_wallet_profile", "arguments": {"address": SAMPLE_ADDR}},
            }
        )
        assert c4 is not None
        self.assertFalse(c4["result"]["isError"])

    def test_error_handling_and_oversized_line(self) -> None:
        srv, _ = self._make_server([])
        bad_method = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "nope"})
        assert bad_method is not None
        self.assertEqual(bad_method["error"]["code"], -32601)

        bad_tool = srv.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "missing"}}
        )
        assert bad_tool is not None
        self.assertEqual(bad_tool["error"]["code"], -32602)

        bad_arg = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "bsc_token_preflight", "arguments": {"address": USDT_ADDR, "extra": 1}},
            }
        )
        assert bad_arg is not None
        self.assertTrue(bad_arg["result"]["isError"])

        stdin = io.StringIO("{not json\n" + ("a" * (mcp_server.MAX_STDIN_LINE_BYTES + 100)) + "\n")
        stdout = io.StringIO()
        self.assertEqual(srv.serve_streams(stdin, stdout), 0)
        lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertEqual(lines[1]["error"]["code"], -32600)

    def test_stdio_subprocess_smoke(self) -> None:
        payload = (
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            + "\n"
        )
        proc = subprocess.run(
            [sys.executable, str(ROOT / "mcp_server.py")],
            input=payload,
            text=True,
            capture_output=True,
            timeout=10,
            check=True,
        )
        replies = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(len(replies), 2)
        self.assertEqual(replies[0]["result"]["serverInfo"]["name"], "bsc-x402-toolkit")
        self.assertEqual(len(replies[1]["result"]["tools"]), 6)

    def test_v11_client_and_mcp_tools(self) -> None:
        wbnb = "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c"
        sample_cd = "0x095ea7b3" + ("00" * 12) + "000000000022d473030f116ddee9f6b43ac78ba3" + ("ff" * 32)
        srv, transport = self._make_server(
            [
                (200, {}, json.dumps({"gas_gwei": "0.05"}).encode("utf-8")),
                (200, {}, json.dumps({"verdict": "HIGH_RISK"}).encode("utf-8")),
            ]
        )
        r1 = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "evm_dex_quote",
                    "arguments": {
                        "chain": "bsc",
                        "pair_factory": "pancakev2",
                        "token_in": wbnb,
                        "token_out": USDT_ADDR,
                        "amount_in": "1",
                    },
                },
            }
        )
        assert r1 is not None and not r1["result"]["isError"]
        self.assertIn("/x402/v1/evm/dex-quote?", transport.calls[0]["url"])
        self.assertIn("pair_factory=pancakev2", transport.calls[0]["url"])

        r2 = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "evm_calldata_preflight",
                    "arguments": {"chain": "bsc", "to": USDT_ADDR, "data": sample_cd, "value_wei": "0"},
                },
            }
        )
        assert r2 is not None and not r2["result"]["isError"]
        self.assertEqual(transport.calls[1]["method"], "POST")
        self.assertEqual(json.loads(transport.calls[1]["body"].decode("utf-8"))["to"], USDT_ADDR)

        with self.assertRaises(ValueError):
            srv.client.evm_dex_quote(wbnb, USDT_ADDR, amount_in="1", amount_in_raw="10")
        with self.assertRaises(ValueError):
            srv.client.evm_calldata_preflight("bsc", USDT_ADDR, "0x09 5e")
        with self.assertRaises(ValueError):
            srv.client.evm_calldata_preflight("solana", USDT_ADDR, "0x")
        with self.assertRaises(ValueError):
            srv.client.evm_calldata_preflight("bsc", USDT_ADDR, "0x" + ("ab" * (8 * 1024 + 1)))


class VerifyBep20ReceiptTests(unittest.TestCase):
    def _make_transport(
        self,
        *,
        chain_id: int = 56,
        receipt: Mapping[str, Any] | None = None,
        latest_block: int = 1005,
        fail_urls: set[str] | None = None,
    ) -> Any:
        fail_urls = fail_urls or set()

        def transport(url: str, payload: Mapping[str, Any], timeout: float) -> Mapping[str, Any]:
            if url in fail_urls:
                raise RuntimeError("boom")
            method = payload["method"]
            if method == "eth_chainId":
                result: Any = hex(chain_id)
            elif method == "eth_getTransactionReceipt":
                result = receipt
            elif method == "eth_blockNumber":
                result = hex(latest_block)
            else:
                raise AssertionError(f"unexpected method: {method}")
            return {"jsonrpc": "2.0", "id": payload["id"], "result": result}

        return transport

    def _valid_receipt(
        self,
        *,
        status: str = "0x1",
        block_number: int = 1000,
        logs: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if logs is None:
            logs = [
                {
                    "address": USDT_ADDR,
                    "logIndex": "0x3",
                    "transactionHash": SAMPLE_TX,
                    "removed": False,
                    "topics": [
                        receipt_ex.TRANSFER_TOPIC0,
                        _pad_topic_addr(OTHER_ADDR),
                        _pad_topic_addr(SAMPLE_ADDR),
                    ],
                    "data": _encode_uint256(20_000_000_000_000_000),  # 0.02 USDT
                }
            ]
        return {"status": status, "blockNumber": hex(block_number), "logs": logs}

    def test_amount_parsing_exact_no_floats(self) -> None:
        self.assertEqual(receipt_ex.parse_token_amount("0.02"), 20_000_000_000_000_000)
        self.assertEqual(receipt_ex.parse_token_amount(Decimal("1.5")), 1_500_000_000_000_000_000)
        with self.assertRaises(TypeError):
            receipt_ex.parse_token_amount(0.02)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            receipt_ex.parse_token_amount(1)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            receipt_ex.parse_token_amount("0." + "1" * 19)

    def test_valid_receipt_and_rpc_fallback(self) -> None:
        t = self._make_transport(
            receipt=self._valid_receipt(),
            fail_urls={receipt_ex.DEFAULT_RPC_URLS[0]},
        )
        res = receipt_ex.verify_bep20_usdt_receipt(SAMPLE_TX, min_amount="0.02", transport=t)
        self.assertTrue(res.ok)
        self.assertEqual(res.code, "VERIFIED")
        self.assertEqual(res.amount_formatted, "0.02")
        self.assertEqual(res.confirmations, 6)
        self.assertEqual(res.rpc_url, receipt_ex.DEFAULT_RPC_URLS[1])

    def test_wrong_chain_reverted_unconfirmed_and_null(self) -> None:
        t_chain = self._make_transport(chain_id=1, receipt=self._valid_receipt())
        self.assertEqual(
            receipt_ex.verify_bep20_usdt_receipt(SAMPLE_TX, transport=t_chain).code,
            "RPC_UNAVAILABLE",
        )
        t_rev = self._make_transport(receipt=self._valid_receipt(status="0x0"))
        self.assertEqual(
            receipt_ex.verify_bep20_usdt_receipt(SAMPLE_TX, transport=t_rev).code,
            "TX_REVERTED",
        )
        t_conf = self._make_transport(receipt=self._valid_receipt(block_number=1004), latest_block=1005)
        self.assertEqual(
            receipt_ex.verify_bep20_usdt_receipt(SAMPLE_TX, min_confirmations=3, transport=t_conf).code,
            "INSUFFICIENT_CONFIRMATIONS",
        )
        t_null = self._make_transport(receipt=None)
        self.assertEqual(
            receipt_ex.verify_bep20_usdt_receipt(SAMPLE_TX, transport=t_null).code,
            "TX_NOT_FOUND",
        )
        mismatched = self._valid_receipt(
            logs=[
                {
                    "address": USDT_ADDR,
                    "logIndex": "0x0",
                    "topics": [
                        receipt_ex.TRANSFER_TOPIC0,
                        _pad_topic_addr(OTHER_ADDR),
                        _pad_topic_addr(SAMPLE_ADDR),
                    ],
                    "data": _encode_uint256(20_000_000_000_000_000),
                }
            ]
        )
        mismatched["transactionHash"] = "0x" + "cd" * 32
        t_mismatch = self._make_transport(receipt=mismatched)
        self.assertEqual(
            receipt_ex.verify_bep20_usdt_receipt(SAMPLE_TX, transport=t_mismatch).code,
            "MALFORMED_RECEIPT",
        )

    def test_contract_recipient_amount_removed_and_dirty_topic(self) -> None:
        bad_token = self._valid_receipt(
            logs=[
                {
                    "address": FAKE_TOKEN,
                    "logIndex": "0x0",
                    "topics": [
                        receipt_ex.TRANSFER_TOPIC0,
                        _pad_topic_addr(OTHER_ADDR),
                        _pad_topic_addr(SAMPLE_ADDR),
                    ],
                    "data": _encode_uint256(50_000_000_000_000_000),
                }
            ]
        )
        self.assertEqual(
            receipt_ex.verify_bep20_usdt_receipt(SAMPLE_TX, transport=self._make_transport(receipt=bad_token)).code,
            "WRONG_TOKEN_CONTRACT",
        )

        bad_recip = self._valid_receipt(
            logs=[
                {
                    "address": USDT_ADDR,
                    "logIndex": "0x0",
                    "topics": [
                        receipt_ex.TRANSFER_TOPIC0,
                        _pad_topic_addr(OTHER_ADDR),
                        _pad_topic_addr(OTHER_ADDR),
                    ],
                    "data": _encode_uint256(50_000_000_000_000_000),
                }
            ]
        )
        self.assertEqual(
            receipt_ex.verify_bep20_usdt_receipt(SAMPLE_TX, transport=self._make_transport(receipt=bad_recip)).code,
            "WRONG_RECIPIENT",
        )

        res_low = receipt_ex.verify_bep20_usdt_receipt(
            SAMPLE_TX, min_amount="0.03", transport=self._make_transport(receipt=self._valid_receipt())
        )
        self.assertEqual(res_low.code, "INSUFFICIENT_AMOUNT")

        dirty_and_removed = self._valid_receipt(
            logs=[
                {
                    "address": USDT_ADDR,
                    "logIndex": "0x0",
                    "removed": True,
                    "topics": [
                        receipt_ex.TRANSFER_TOPIC0,
                        _pad_topic_addr(OTHER_ADDR),
                        _pad_topic_addr(SAMPLE_ADDR),
                    ],
                    "data": _encode_uint256(99_000_000_000_000_000),
                },
                {
                    "address": USDT_ADDR,
                    "logIndex": "0x1",
                    "topics": [
                        receipt_ex.TRANSFER_TOPIC0,
                        _pad_topic_addr(OTHER_ADDR),
                        "0x" + "1" + ("0" * 23) + SAMPLE_ADDR[2:],  # non-zero upper bytes
                    ],
                    "data": _encode_uint256(99_000_000_000_000_000),
                },
            ]
        )
        self.assertEqual(
            receipt_ex.verify_bep20_usdt_receipt(
                SAMPLE_TX, transport=self._make_transport(receipt=dirty_and_removed)
            ).code,
            "NO_MATCHING_TRANSFER",
        )

    def test_log_index_selection_and_cli_help(self) -> None:
        multi = self._valid_receipt(
            logs=[
                {
                    "address": USDT_ADDR,
                    "logIndex": "0x2",
                    "transactionHash": SAMPLE_TX,
                    "topics": [
                        receipt_ex.TRANSFER_TOPIC0,
                        _pad_topic_addr(OTHER_ADDR),
                        _pad_topic_addr(SAMPLE_ADDR),
                    ],
                    "data": _encode_uint256(10_000_000_000_000_000),  # 0.01 USDT
                },
                {
                    "address": USDT_ADDR,
                    "logIndex": "0x5",
                    "transactionHash": SAMPLE_TX,
                    "topics": [
                        receipt_ex.TRANSFER_TOPIC0,
                        _pad_topic_addr(OTHER_ADDR),
                        _pad_topic_addr(SAMPLE_ADDR),
                    ],
                    "data": _encode_uint256(50_000_000_000_000_000),  # 0.05 USDT
                },
            ]
        )
        t = self._make_transport(receipt=multi)
        r_idx2 = receipt_ex.verify_bep20_usdt_receipt(
            SAMPLE_TX, min_amount="0.02", log_index=2, transport=t
        )
        self.assertEqual(r_idx2.code, "INSUFFICIENT_AMOUNT")
        self.assertEqual(r_idx2.log_index, 2)
        r_idx5 = receipt_ex.verify_bep20_usdt_receipt(
            SAMPLE_TX, min_amount="0.05", log_index=5, transport=t
        )
        self.assertTrue(r_idx5.ok)
        self.assertEqual(r_idx5.amount_formatted, "0.05")


if __name__ == "__main__":
    unittest.main()
