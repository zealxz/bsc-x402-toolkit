#!/usr/bin/env python3
"""Quickstart Python example for Nova Chain & Agent Utility Suite (x402 v2)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from client import DEFAULT_BASE_URL, NovaX402Client, PaymentCredentials  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Call Nova x402 v2 endpoints.")
    parser.add_argument("--base-url", default=os.environ.get("NOVA_X402_BASE_URL", DEFAULT_BASE_URL))
    parser.add_argument(
        "--token",
        default="0x55d398326f99059ff775485246999027b3197955",
        help="BSC token address for token-preflight (default: BEP20 USDT)",
    )
    parser.add_argument(
        "--payment-signature",
        default=os.environ.get("NOVA_PAYMENT_SIGNATURE"),
        help="Optional x402 v2 PAYMENT-SIGNATURE header (Permit2 or EIP-3009)",
    )
    parser.add_argument(
        "--payment-tx",
        default=os.environ.get("NOVA_PAYMENT_TX"),
        help="Optional direct BSC BEP20 USDT transaction hash (X-Payment-Tx)",
    )
    args = parser.parse_args()

    client = NovaX402Client(base_url=args.base_url)

    print("=== 1. Free health check ===")
    print(json.dumps(client.get_health().data, indent=2))

    payment = None
    if args.payment_signature or args.payment_tx:
        payment = PaymentCredentials(
            payment_signature=args.payment_signature,
            payment_tx=args.payment_tx,
        )

    print("=== 2. BSC token-preflight ===")
    resp = client.bsc_token_preflight(args.token, payment=payment)
    print(f"HTTP {resp.status_code} (ok={resp.ok})")
    if resp.status_code == 402:
        print(json.dumps(resp.payment_required, indent=2))
        return 0
    print(json.dumps(resp.data, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
