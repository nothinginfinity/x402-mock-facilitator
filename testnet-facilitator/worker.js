// x402-testnet-facilitator
//
// A REAL x402 facilitator for Base Sepolia USDC only. /verify checks an EIP-3009 TransferWithAuthorization (signature,
// time window, payee allow-list or Slop Talk wallet, amount cap, payer balance, authorization not yet used). /settle submits
// USDC.transferWithAuthorization on chain from a relayer key we hold and fund, and waits for the receipt.
//
// Why it exists: the public x402.org facilitator's relayer ran out of Base Sepolia ETH on 2026-12-04, so every settle
// reverted ("gas required exceeds allowance") and Slop Talk agents couldn't buy passes. Running our own removes that
// dependency. Testnet only: no mainnet setting exists.
//
// Honesty contract with x402-sub-agent-mcp (draft-outcome.js classifies on this):
//  - refused BEFORE anything is broadcast  -> HTTP 200, success:false, errorReason, NO transaction  (nothing sent)
//  - broadcast but not confirmed as paid   -> success:false WITH the transaction hash               (chain decides)
//  - a send whose fate is unknown          -> HTTP 502                                               (uncertain)
//  - confirmed                             -> success:true, transaction + txHash
//
// Config: RELAYER_PRIVATE_KEY (secret), ALLOWED_PAY_TO (comma list), MAX_VALUE_ATOMIC, RPC_URLS (comma list),
// ALLOWED_AGENT_PREFIX and the X402_DB binding (2026-12-21, Jared: "Allow every wallet"): besides ALLOWED_PAY_TO, a payee
// may be any ACTIVE Base Sepolia USDC wallet in x402-sub-agent-mcp's own agent_wallets table whose agent_id starts with
// ALLOWED_AGENT_PREFIX ("slop-": every wallet Slop Talk made). The table is only read. Without the binding or the
// prefix, only ALLOWED_PAY_TO is paid, as before.
// Deployed with workers_dev off: x402 reaches it only through a service binding.

import { verifyTypedData, createPublicClient, createWalletClient, http, fallback, parseSignature, isAddress, getAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { baseSepolia } from 'viem/chains';

export const VERSION = '0.2.0';
export const WORKER = 'x402-testnet-facilitator';
export const NETWORK = 'base-sepolia';
export const CHAIN_ID = 84532;
export const USDC = '0x036CbD53842c5426634e7929541eC2318f3dCF7e';
const DEFAULT_RPCS = ['https://sepolia.base.org', 'https://base-sepolia-rpc.publicnode.com'];
const DEFAULT_MAX_VALUE = 1_000_000n; // 1 USDC
const VALID_BEFORE_MARGIN_S = 10;      // the authorization must outlive the settle
const GAS_HEADROOM_PCT = 130n;         // need 1.3x the estimated cost before sending
const LOW_BALANCE_SETTLES = 200n;      // /status warns below this many settles
const STATUS_GAS = 90_000n;            // rough gas per settle, for /status estimates only
const RECEIPT_TIMEOUT_MS = 20_000;

export const USDC_ABI = [
  { type: 'function', name: 'transferWithAuthorization', stateMutability: 'nonpayable', inputs: [
    { name: 'from', type: 'address' }, { name: 'to', type: 'address' }, { name: 'value', type: 'uint256' },
    { name: 'validAfter', type: 'uint256' }, { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' },
    { name: 'v', type: 'uint8' }, { name: 'r', type: 'bytes32' }, { name: 's', type: 'bytes32' }], outputs: [] },
  { type: 'function', name: 'balanceOf', stateMutability: 'view', inputs: [{ name: 'account', type: 'address' }], outputs: [{ type: 'uint256' }] },
  { type: 'function', name: 'authorizationState', stateMutability: 'view', inputs: [{ name: 'authorizer', type: 'address' }, { name: 'nonce', type: 'bytes32' }], outputs: [{ type: 'bool' }] }
];
const TYPES = { TransferWithAuthorization: [
  { name: 'from', type: 'address' }, { name: 'to', type: 'address' }, { name: 'value', type: 'uint256' },
  { name: 'validAfter', type: 'uint256' }, { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' }] };
const NONCE_RE = /^0x[0-9a-fA-F]{64}$/;
const UINT_RE = /^[0-9]{1,78}$/;

export function configFrom(env) {
  const allowed = String(env.ALLOWED_PAY_TO || '').split(',').map(s => s.trim()).filter(Boolean);
  const max = UINT_RE.test(String(env.MAX_VALUE_ATOMIC || '')) ? BigInt(env.MAX_VALUE_ATOMIC) : DEFAULT_MAX_VALUE;
  const rpcs = String(env.RPC_URLS || '').split(',').map(s => s.trim()).filter(u => /^https:\/\//.test(u));
  const prefix = String(env.ALLOWED_AGENT_PREFIX || '').trim();
  return { allowedPayTo: new Set(allowed.filter(isAddress).map(a => a.toLowerCase())), maxValue: max, rpcs: rpcs.length ? rpcs : DEFAULT_RPCS,
    agentPrefix: AGENT_PREFIX_RE.test(prefix) ? prefix : '' };
}

const invalid = reason => ({ isValid: false, invalidReason: reason });
const AGENT_PREFIX_RE = /^[a-z0-9][a-z0-9-]{0,31}-$/;

// Is `to` a payee? The fixed allow-list first, then an active wallet in x402's agent_wallets with the allowed agent_id
// prefix. Read only; an error while reading refuses the payment (nothing is sent).
export async function payeeAllowed(to, deps) {
  const { cfg, walletDb } = deps;
  const addr = String(to).toLowerCase();
  if (cfg.allowedPayTo.has(addr)) return { ok: true, via: 'allow_list' };
  if (!walletDb || !cfg.agentPrefix) return { ok: false, reason: 'pay_to_not_allowed' };
  try {
    const row = await walletDb.prepare("SELECT agent_id FROM agent_wallets WHERE lower(wallet_address)=? AND status='active' AND network=? AND asset='USDC' AND substr(agent_id,1,?)=? LIMIT 1")
      .bind(addr, NETWORK, cfg.agentPrefix.length, cfg.agentPrefix).first();
    return row ? { ok: true, via: 'agent_wallet' } : { ok: false, reason: 'pay_to_not_allowed' };
  } catch { return { ok: false, reason: 'pay_to_lookup_failed' }; }
}

// Everything /verify checks; /settle runs it again right before sending.
export async function check(body, deps) {
  const { cfg, publicClient } = deps;
  const p = body && body.paymentPayload, q = body && body.paymentRequirements;
  if (!p || !q) return invalid('invalid_payload');
  if (p.scheme !== 'exact' || q.scheme !== 'exact') return invalid('unsupported_scheme');
  if (p.network !== NETWORK || q.network !== NETWORK) return invalid('invalid_network');
  if (String(q.asset || '').toLowerCase() !== USDC.toLowerCase()) return invalid('unsupported_asset');
  const extra = q.extra || {};
  if (extra.name !== 'USDC' || String(extra.version) !== '2') return invalid('invalid_eip712_domain');
  const auth = p.payload && p.payload.authorization, sig = p.payload && p.payload.signature;
  if (!auth || typeof sig !== 'string') return invalid('invalid_payload');
  if (!isAddress(auth.from) || !isAddress(auth.to) || !isAddress(q.payTo || '')) return invalid('invalid_address');
  if (!UINT_RE.test(String(auth.value)) || !UINT_RE.test(String(auth.validAfter)) || !UINT_RE.test(String(auth.validBefore)) || !UINT_RE.test(String(q.maxAmountRequired))) return invalid('invalid_payload');
  if (!NONCE_RE.test(String(auth.nonce))) return invalid('invalid_nonce');
  if (auth.to.toLowerCase() !== q.payTo.toLowerCase()) return invalid('invalid_exact_evm_payload_recipient_mismatch');
  const value = BigInt(auth.value);
  if (value <= 0n || value !== BigInt(q.maxAmountRequired)) return invalid('invalid_exact_evm_payload_authorization_value');
  if (value > cfg.maxValue) return invalid('value_above_cap');
  const payee = await payeeAllowed(auth.to, deps);
  if (!payee.ok) return invalid(payee.reason);
  const now = BigInt(Math.floor((deps.now ? deps.now() : Date.now()) / 1000));
  if (BigInt(auth.validAfter) > now) return invalid('invalid_exact_evm_payload_authorization_valid_after');
  if (BigInt(auth.validBefore) <= now + BigInt(VALID_BEFORE_MARGIN_S)) return invalid('invalid_exact_evm_payload_authorization_valid_before');
  let ok = false;
  try {
    ok = await verifyTypedData({
      address: auth.from, domain: { name: 'USDC', version: '2', chainId: CHAIN_ID, verifyingContract: USDC },
      types: TYPES, primaryType: 'TransferWithAuthorization',
      message: { from: auth.from, to: auth.to, value, validAfter: BigInt(auth.validAfter), validBefore: BigInt(auth.validBefore), nonce: auth.nonce },
      signature: sig
    });
  } catch { ok = false; }
  if (!ok) return invalid('invalid_exact_evm_payload_signature');
  let used, balance;
  try {
    [used, balance] = await Promise.all([
      publicClient.readContract({ address: USDC, abi: USDC_ABI, functionName: 'authorizationState', args: [auth.from, auth.nonce] }),
      publicClient.readContract({ address: USDC, abi: USDC_ABI, functionName: 'balanceOf', args: [auth.from] })
    ]);
  } catch { return invalid('rpc_unavailable'); }
  if (used) return invalid('authorization_used');
  if (BigInt(balance) < value) return invalid('insufficient_funds');
  return { isValid: true, payer: getAddress(auth.from) };
}

// Walk an error's cause chain.
function causes(e) { const out = []; for (let c = e, i = 0; c && i < 8; c = c.cause, i++) out.push(c); return out; }
// A send error is "rejected" (nothing broadcast) only when the node answered with a JSON-RPC error. A timeout or a
// transport failure may have broadcast the transaction, so it stays uncertain.
export function classifySendError(e) {
  const chain = causes(e);
  const text = chain.map(c => String((c && (c.details || c.shortMessage || c.message)) || '')).join(' | ');
  if (chain.some(c => c && /TimeoutError|HttpRequestError|WebSocketRequestError/.test(c.name || ''))) return { rejected: false, reason: 'send_uncertain' };
  if (/insufficient funds/i.test(text)) return { rejected: true, reason: 'facilitator_out_of_gas' };
  if (/nonce too low|replacement transaction underpriced|already known/i.test(text)) return { rejected: true, reason: 'facilitator_busy' };
  if (chain.some(c => c && typeof c.code === 'number')) return { rejected: true, reason: 'send_rejected' };
  return { rejected: false, reason: 'send_uncertain' };
}

export async function settle(body, deps) {
  const { publicClient, walletClient, account } = deps;
  const network = NETWORK;
  const c = await check(body, deps);
  if (!c.isValid) return { status: 200, body: { success: false, errorReason: c.invalidReason, transaction: '', network } };
  const auth = body.paymentPayload.payload.authorization;
  const sig = parseSignature(body.paymentPayload.payload.signature);
  const v = sig.v !== undefined ? Number(sig.v) : Number(sig.yParity) + 27;
  const args = [auth.from, auth.to, BigInt(auth.value), BigInt(auth.validAfter), BigInt(auth.validBefore), auth.nonce, v, sig.r, sig.s];
  // Simulate + estimate before spending anything: a call that would revert is refused here, nothing broadcast.
  let gas, fees, balance;
  try {
    [gas, fees, balance] = await Promise.all([
      publicClient.estimateContractGas({ address: USDC, abi: USDC_ABI, functionName: 'transferWithAuthorization', args, account }),
      publicClient.estimateFeesPerGas(),
      publicClient.getBalance({ address: account.address })
    ]);
  } catch (e) {
    const k = classifySendError(e);
    // A revert in simulation is an explicit refusal; only a transport failure is ambiguous here, and nothing was sent.
    return { status: 200, body: { success: false, errorReason: k.reason === 'send_uncertain' ? 'rpc_unavailable' : (k.reason === 'send_rejected' ? 'simulation_reverted' : k.reason), transaction: '', network, payer: c.payer } };
  }
  const maxFee = BigInt(fees.maxFeePerGas ?? fees.gasPrice ?? 0n);
  if (BigInt(balance) * 100n < gas * maxFee * GAS_HEADROOM_PCT) {
    return { status: 200, body: { success: false, errorReason: 'facilitator_out_of_gas', transaction: '', network, payer: c.payer } };
  }
  let hash;
  try {
    hash = await walletClient.writeContract({ address: USDC, abi: USDC_ABI, functionName: 'transferWithAuthorization', args, account, chain: baseSepolia, gas: gas * 12n / 10n });
  } catch (e) {
    const k = classifySendError(e);
    if (k.rejected) return { status: 200, body: { success: false, errorReason: k.reason, transaction: '', network, payer: c.payer } };
    return { status: 502, body: { success: false, errorReason: 'send_uncertain', transaction: '', network, payer: c.payer } };
  }
  let receipt;
  try {
    receipt = await publicClient.waitForTransactionReceipt({ hash, timeout: RECEIPT_TIMEOUT_MS });
  } catch {
    // Broadcast, not yet confirmed: hand back the hash so the caller reads the chain.
    return { status: 200, body: { success: false, errorReason: 'receipt_timeout', transaction: hash, txHash: hash, network, payer: c.payer } };
  }
  if (receipt.status !== 'success') return { status: 200, body: { success: false, errorReason: 'transaction_reverted', transaction: hash, txHash: hash, network, payer: c.payer } };
  return { status: 200, body: { success: true, transaction: hash, txHash: hash, network, payer: c.payer } };
}

export async function status(deps) {
  const { cfg, publicClient, account } = deps;
  const out = { ok: true, worker: WORKER, version: VERSION, mode: 'testnet_real', network: NETWORK, chain_id: CHAIN_ID, asset: USDC,
    relayer: account ? account.address : null, allowed_pay_to: [...cfg.allowedPayTo], allowed_agent_prefix: cfg.agentPrefix || null, agent_wallets_readable: !!(deps.walletDb && cfg.agentPrefix), max_value_atomic: String(cfg.maxValue),
    supported: [{ scheme: 'exact', network: NETWORK }] };
  if (!account) return { ...out, ok: false, error: 'relayer_not_configured' };
  try {
    const [bal, fees] = await Promise.all([publicClient.getBalance({ address: account.address }), publicClient.estimateFeesPerGas()]);
    const per = STATUS_GAS * BigInt(fees.maxFeePerGas ?? fees.gasPrice ?? 1n);
    const left = per > 0n ? BigInt(bal) / per : 0n;
    return { ...out, relayer_eth_wei: String(bal), settles_left_estimate: String(left), low_balance: left < LOW_BALANCE_SETTLES };
  } catch { return { ...out, ok: false, error: 'rpc_unavailable' }; }
}

function j(data, s = 200) { return new Response(JSON.stringify(data), { status: s, headers: { 'content-type': 'application/json;charset=utf-8', 'cache-control': 'no-store' } }); }

export function depsFromEnv(env) {
  const cfg = configFrom(env);
  const transport = fallback(cfg.rpcs.map(u => http(u, { timeout: 8_000 })));
  const publicClient = createPublicClient({ chain: baseSepolia, transport });
  const key = String(env.RELAYER_PRIVATE_KEY || '');
  const account = /^0x[0-9a-fA-F]{64}$/.test(key) ? privateKeyToAccount(key) : null;
  const walletClient = account ? createWalletClient({ account, chain: baseSepolia, transport }) : null;
  return { cfg, publicClient, walletClient, account, walletDb: env.X402_DB || null };
}

export async function handle(req, deps) {
  const url = new URL(req.url);
  if (url.pathname === '/' || url.pathname === '/status' || url.pathname === '/health') return j(await status(deps));
  if (url.pathname === '/supported') return j({ kinds: [{ scheme: 'exact', network: NETWORK }] });
  if (req.method !== 'POST' || (url.pathname !== '/verify' && url.pathname !== '/settle')) return j({ ok: false, error: 'not_found' }, 404);
  let body; try { body = await req.json(); } catch { body = null; }
  if (url.pathname === '/verify') return j(await check(body, deps));
  if (!deps.account) return j({ success: false, errorReason: 'relayer_not_configured', transaction: '', network: NETWORK });
  const r = await settle(body, deps);
  return j(r.body, r.status);
}

export default {
  async fetch(req, env) {
    try { return await handle(req, depsFromEnv(env)); }
    catch (e) { return j({ ok: false, error: 'internal_error' }, 500); }
  }
};
