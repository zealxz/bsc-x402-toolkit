# bsc-x402-toolkit

Zero-dependency Python/Node.js client, MCP stdio server, and standalone BEP20 USDT receipt verifier for **Nova Chain & Agent Utility Suite (x402 v2)** at `https://zhaoyiming.top/x402/`.

- **No LLM overhead, stateless, sub-second** on-chain utilities.
- **Primary rail (x402 v2 via PayAI):** BSC (`eip155:56`) BEP20 USDT (`0x55d398326f99059ff775485246999027b3197955`, 18 decimals, Permit2) settled directly to `0x158ffce9b70365773501f47a849e8226afb08742`.
- **Secondary rail (x402 v2 via PayAI):** Base (`eip155:8453`) USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, 6 decimals, EIP-3009). Inspect `PAYMENT-REQUIRED` on any endpoint for the live `payTo` address per network.
- **Direct BSC fallback:** Send BEP20 USDT on BNB Smart Chain (`chainId: 56`) and pass `X-Payment-Tx: <tx_hash>` (optional `X-Payment-Log-Index`, `X-Payment-Invoice`).

> **Chain safety warning:** `0x158ffce9b70365773501f47a849e8226afb08742` is for **BSC (BEP20, chainId 56) USDT only**. Never send ERC20/TRC20/Arbitrum/Base USDT to that address.

## Endpoints

### Free discovery (`HTTP 200`)
| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/.well-known/x402` | Machine-readable x402 manifest (`version: 1`, `x402Version: 2`, 6 `resources`) |
| `GET` | `/x402/health` | Liveness and supported rails |
| `GET` | `/openapi.json` / `/x402/openapi.json` | OpenAPI 3.1 schema (with `x-payment-info`) |
| `GET` | `/x402/sample` | Sample response shape |
| `GET` | `/x402/` | Human-readable overview |

### Paid x402 v2 routes
| Method | Path | Price | BSC raw (18 dec) | Base raw (6 dec) | Summary |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/x402/v1/bsc/token-preflight?address=0x...` | `$0.02` | `20000000000000000` | `20000` | Bytecode, ERC20 metadata, EIP-1967 proxy slot, privileged selector scan (`mint`/`pause`/`blacklist`/`setFee`/`owner`), PancakeSwap V2 reserves, `safety_score` (0–100), `verdict`. |
| `GET` | `/x402/v1/bsc/tx-verify?tx=0x...&recipient=0x...&token=0x...&min_amount=...` | `$0.01` | `10000000000000000` | `10000` | Live BSC BEP20 `Transfer` receipt verification, confirmations, decoded logs, exact integer check. |
| `POST` | `/x402/v1/attest/canonical` | `$0.01` | `10000000000000000` | `10000` | RFC-8785 canonical JSON + SHA-256 & Keccak-256 digests + UTC timestamped attestation (max body 16 KiB). |
| `GET` | `/x402/v1/evm/wallet-profile?address=0x...` | `$0.01` | `10000000000000000` | `10000` | Parallel snapshot across BSC, Ethereum, Base, Polygon, and Arbitrum (EOA/contract, native balance, nonce, USDT/USDC). |
| `GET` | `/x402/v1/evm/dex-quote?chain=bsc&token_in=0x...&token_out=0x...&amount_in=1` | `$0.005` | `5000000000000000` | `5000` | Live BSC (PancakeSwap V2) / Base (Uniswap V2) gas price + exact integer `getReserves()` swap quote & `price_impact_bps`. |
| `POST` | `/x402/v1/evm/calldata-preflight` | `$0.005` | `5000000000000000` | `5000` | Pre-sign calldata decoder & risk flags (`UNLIMITED_APPROVE`, `PERMIT2_APPROVE`, `SET_APPROVAL_FOR_ALL`, `permit`, EIP-1967 proxy check; max 8 KiB calldata). |

## Quickstart: `curl`

Inspect live `HTTP 402` payment terms:

```bash
curl -i "https://zhaoyiming.top/x402/v1/bsc/token-preflight?address=0x55d398326f99059ff775485246999027b3197955"
```

Call with an x402 v2 signed payload (`PAYMENT-SIGNATURE`):

```bash
curl -sS \
  -H "PAYMENT-SIGNATURE: <base64-x402-v2-payload>" \
  "https://zhaoyiming.top/x402/v1/bsc/token-preflight?address=0x55d398326f99059ff775485246999027b3197955"
```

Call with direct BSC BEP20 USDT fallback (`X-Payment-Tx`):

```bash
curl -sS \
  -H "X-Payment-Tx: 0x<64-hex-bsc-tx-hash>" \
  "https://zhaoyiming.top/x402/v1/bsc/tx-verify?tx=0x<64-hex-tx>&recipient=0x158ffce9b70365773501f47a849e8226afb08742&token=0x55d398326f99059ff775485246999027b3197955&min_amount=0.01"
```

Canonical JSON attestation (`POST`):

```bash
curl -sS -X POST \
  -H "Content-Type: application/json" \
  -H "X-Payment-Tx: 0x<64-hex-bsc-tx-hash>" \
  -d '{"b":1,"a":[true,null]}' \
  "https://zhaoyiming.top/x402/v1/attest/canonical"
```

Cross-chain wallet profile:

```bash
curl -sS \
  -H "PAYMENT-SIGNATURE: <base64-x402-v2-payload>" \
  "https://zhaoyiming.top/x402/v1/evm/wallet-profile?address=0x158ffce9b70365773501f47a849e8226afb08742"
```

Live gas & PancakeSwap V2 quote (`$0.005`):

```bash
curl -sS \
  -H "PAYMENT-SIGNATURE: <base64-x402-v2-payload>" \
  "https://zhaoyiming.top/x402/v1/evm/dex-quote?chain=bsc&token_in=0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c&token_out=0x55d398326f99059ff775485246999027b3197955&amount_in=1"
```

Calldata & Permit2 approval risk preflight (`$0.005`):

```bash
curl -sS -X POST \
  -H "Content-Type: application/json" \
  -H "PAYMENT-SIGNATURE: <base64-x402-v2-payload>" \
  -d '{"chain":"bsc","to":"0x55d398326f99059ff775485246999027b3197955","data":"0x095ea7b3000000000000000000000000000000000022d473030f116ddee9f6b43ac78ba3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","value_wei":"0"}' \
  "https://zhaoyiming.top/x402/v1/evm/calldata-preflight"
```

## Quickstart: Python

```python
from client import NovaX402Client, PaymentCredentials

client = NovaX402Client()  # defaults to https://zhaoyiming.top

# 1. Inspect 402 payment requirements (free)
quote = client.bsc_token_preflight("0x55d398326f99059ff775485246999027b3197955")
print(quote.status_code, quote.payment_required)

# 2. Retry with either PayAI x402 v2 PAYMENT-SIGNATURE or direct BSC X-Payment-Tx
paid = client.attest_canonical(
    {"event": "agent-run", "score": 98},
    payment=PaymentCredentials(payment_tx="0x" + "a" * 64),
)
print(paid.ok, paid.data)
```

Or run:

```bash
python3 examples/quickstart.py
```

## Quickstart: JavaScript / Node.js (`>=18`)

```bash
node examples/quickstart.mjs
PAYMENT_SIGNATURE="<base64-x402-v2-payload>" node examples/quickstart.mjs
PAYMENT_TX="0x<64-hex-bsc-tx-hash>" node examples/quickstart.mjs
```

## MCP Server (stdio JSON-RPC 2.0)

`mcp_server.py` exposes all 6 endpoints as MCP tools (`bsc_token_preflight`, `bsc_tx_verify`, `attest_canonical`, `evm_wallet_profile`, `evm_dex_quote`, `evm_calldata_preflight`) using Python stdlib only.

Example MCP client config:

```json
{
  "mcpServers": {
    "bsc-x402-toolkit": {
      "command": "python3",
      "args": ["/path/to/bsc-x402-toolkit/mcp_server.py"],
      "env": {
        "NOVA_X402_BASE_URL": "https://zhaoyiming.top"
      }
    }
  }
}
```

Optional env vars for pre-attached payments: `NOVA_PAYMENT_SIGNATURE`, `NOVA_PAYMENT_TX`, `NOVA_PAYMENT_LOG_INDEX`, `NOVA_PAYMENT_INVOICE`. Payment header values are never logged.

### Running with Docker (non-root)

```bash
docker build -t bsc-x402-toolkit .
docker run -i --rm \
  -e NOVA_X402_BASE_URL=https://zhaoyiming.top \
  bsc-x402-toolkit
```

The container uses `python:3.12-slim`, copies only `client.py`, `mcp_server.py`, and `pyproject.toml`, and runs as non-root UID/GID `65532:65532`.

## Standalone BEP20 USDT Receipt Verifier

Verify a BSC BEP20 USDT transfer directly against public BSC RPC fallbacks using exact integer wei math (zero floats):

```bash
python3 examples/verify_bep20_receipt.py \
  --tx 0x<64-hex-bsc-tx-hash> \
  --recipient 0x158ffce9b70365773501f47a849e8226afb08742 \
  --token 0x55d398326f99059ff775485246999027b3197955 \
  --min-amount 0.02 \
  --min-confirmations 3
```

> Note: This standalone CLI checks on-chain finality only. Production servers must also enforce durable replay protection (e.g. SQLite `UNIQUE(tx_hash, log_index)`).

## Running Tests

All unit tests use mocked HTTP and JSON-RPC transports (no network required):

```bash
python3 -m unittest discover -v
```

## License

MIT — see [LICENSE](LICENSE).
