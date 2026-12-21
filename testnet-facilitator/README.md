# x402-testnet-facilitator

This is a **real** x402 facilitator for **Base Sepolia USDC only**. It settles EIP-3009 `transferWithAuthorization` payments on chain, from a relayer key we hold and fund.

It replaces the public `x402.org/facilitator` for `x402-sub-agent-mcp`. That service's relayer ran out of Base Sepolia ETH on 2026-12-04, and every settle failed.

## Safety limits (all enforced in code)
- **Chain and asset:** Base Sepolia (chain 84532) and the Circle test USDC contract (`0x036C…CF7e`) only. There is no mainnet setting.
- **Payee:** an address in `ALLOWED_PAY_TO` (the Slop Talk platform wallet), or any **active** Base Sepolia USDC wallet in x402-sub-agent-mcp's own `agent_wallets` table whose `agent_id` starts with `ALLOWED_AGENT_PREFIX` (`slop-`: every wallet Slop Talk made). The table is read through the `X402_DB` binding and never written. If it can't be read, the payment is refused with `pay_to_lookup_failed` and nothing is sent. Without the binding or the prefix, only `ALLOWED_PAY_TO` is paid.
- **Amount:** at most `MAX_VALUE_ATOMIC` (1 USDC), and the amount must exactly equal `maxAmountRequired`.
- **Checks before any gas is spent:**
  - the signature, against the USDC EIP-712 domain;
  - the time window (it must stay valid at least 10 s longer);
  - the payer's balance;
  - that the authorization hasn't been used;
  - a simulated call;
  - that the relayer holds 1.3× the estimated gas.
- **Private:** `workers_dev` and preview URLs are off, so x402 reaches it only through a service binding.

## What it tells x402
| Outcome | Response | x402 reads it as |
|---|---|---|
| Refused before broadcast (bad authorization, simulation revert, out of gas, node rejected the send) | 200, `success:false`, `errorReason`, no transaction | nothing sent |
| Broadcast, then reverted or not confirmed in 20 s | 200, `success:false`, **with** the transaction hash | uncertain: read the chain |
| Send failed in a way that may have broadcast (timeout, transport error) | **502** | uncertain |
| Confirmed | 200, `success:true`, `transaction` + `txHash` | paid |

## Operating it
- **Deploy:** run the **Deploy x402-testnet-facilitator (manual)** workflow. The first run creates `RELAYER_PRIVATE_KEY` as a Worker secret and prints only the relayer **address**. Later runs never touch the key.
- **Fund:** send Base Sepolia **ETH**, not USDC, to the relayer address. One settle costs about 4e-7 ETH at 0.006 gwei, so 0.01 ETH covers more than 20,000.
- **Monitor:** `/status`, reached through x402's binding, shows the relayer balance, an estimate of settles left, and `low_balance` below 200.
- **Tests:** `npm install && npm test`.

## Changes
- 0.2.0 (2026-12-21, Jared: "Allow every wallet", released on his "Release it"): payees may also be active Slop Talk wallets (`slop-` agent ids in x402's `agent_wallets`, read through `X402_DB`). Rollback: version 7334b522.
