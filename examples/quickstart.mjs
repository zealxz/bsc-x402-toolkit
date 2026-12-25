// Zero-dependency Node.js (>=18) quickstart for Nova Chain & Agent Utility Suite (x402 v2).
// Usage:
//   node examples/quickstart.mjs
//   PAYMENT_TX=0x... node examples/quickstart.mjs
//   PAYMENT_SIGNATURE=<base64> node examples/quickstart.mjs

const BASE_URL = (process.env.NOVA_X402_BASE_URL || "https://zhaoyiming.top").replace(/\/$/, "");
const TOKEN = process.env.BSC_TOKEN || "0x55d398326f99059ff775485246999027b3197955";

function decodeB64Json(value) {
  if (!value) return null;
  try {
    return JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

async function main() {
  const url = `${BASE_URL}/x402/v1/bsc/token-preflight?address=${encodeURIComponent(TOKEN)}`;
  const headers = { Accept: "application/json" };

  if (process.env.PAYMENT_SIGNATURE) {
    headers["PAYMENT-SIGNATURE"] = process.env.PAYMENT_SIGNATURE;
  } else if (process.env.PAYMENT_TX) {
    headers["X-Payment-Tx"] = process.env.PAYMENT_TX;
  }

  const res = await fetch(url, { method: "GET", headers, redirect: "manual" });
  if (res.status >= 300 && res.status < 400) {
    throw new Error(`Refusing redirect (HTTP ${res.status}) so payment headers are not forwarded`);
  }
  const rawText = await res.text();
  let body = null;
  try {
    body = rawText ? JSON.parse(rawText) : null;
  } catch {
    body = rawText;
  }

  if (res.status === 402) {
    const terms = decodeB64Json(res.headers.get("payment-required")) || body;
    console.log("HTTP 402 Payment Required:");
    console.log(JSON.stringify(terms, null, 2));
    return;
  }

  if (!res.ok) {
    console.error(`HTTP ${res.status}:`, typeof body === "string" ? body : JSON.stringify(body, null, 2));
    process.exit(1);
  }

  console.log(`HTTP ${res.status}:`);
  const settlement = decodeB64Json(res.headers.get("payment-response"));
  if (settlement) {
    console.log("PAYMENT-RESPONSE:", JSON.stringify(settlement, null, 2));
  }
  console.log(JSON.stringify(body, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
