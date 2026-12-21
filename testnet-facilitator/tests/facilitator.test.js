// x402-testnet-facilitator: real EIP-3009 signatures from throwaway keys; the chain is faked so every path (refusals,
// gas, send errors, receipts) can be forced. The honesty contract: nothing broadcast => 200 + no transaction;
// broadcast => transaction hash; unknown => 502.
import test from 'node:test';
import assert from 'node:assert/strict';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { check, settle, status, handle, configFrom, classifySendError, payeeAllowed, depsFromEnv, USDC, CHAIN_ID } from '../worker.js';
import { DatabaseSync } from 'node:sqlite';

const payer = privateKeyToAccount(generatePrivateKey());
const relayer = privateKeyToAccount(generatePrivateKey());
const PLATFORM = '0x4820fdb3e6482d444c71b5bbc9c15fa24e356bbb';
const NOW = 1_800_000_000_000;
const cfg = configFrom({ ALLOWED_PAY_TO: PLATFORM, MAX_VALUE_ATOMIC: '1000000' });

async function payment({ value = '20000', to = PLATFORM, validAfter = '0', validBefore = String(NOW / 1000 + 300), nonce = '0x' + '11'.repeat(32), signer = payer, sigValue } = {}) {
  const message = { from: payer.address, to, value: BigInt(sigValue ?? value), validAfter: BigInt(validAfter), validBefore: BigInt(validBefore), nonce };
  const signature = await signer.signTypedData({ domain: { name: 'USDC', version: '2', chainId: CHAIN_ID, verifyingContract: USDC },
    types: { TransferWithAuthorization: [{ name: 'from', type: 'address' }, { name: 'to', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'validAfter', type: 'uint256' }, { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' }] },
    primaryType: 'TransferWithAuthorization', message });
  return {
    paymentPayload: { x402Version: 1, scheme: 'exact', network: 'base-sepolia', payload: { signature, authorization: { from: payer.address, to, value, validAfter, validBefore, nonce } } },
    paymentRequirements: { scheme: 'exact', network: 'base-sepolia', maxAmountRequired: value, payTo: to, asset: USDC, extra: { name: 'USDC', version: '2', decimals: 6 } }
  };
}

// A fake chain. Knobs: payer balance, used authorizations, relayer ETH, fees, estimate/write/receipt behaviour.
function chain(o = {}) {
  const st = { usdc: o.usdc ?? 20_000_000n, used: o.used ?? false, eth: o.eth ?? 10n ** 16n, maxFee: o.maxFee ?? 6_000_000n, gas: 60_000n, sent: [], reads: 0 };
  const publicClient = {
    async readContract({ functionName }) { st.reads++; if (o.readsDown) throw new Error('fetch failed'); return functionName === 'balanceOf' ? st.usdc : st.used; },
    async estimateContractGas() { if (o.estimate) throw o.estimate; return st.gas; },
    async estimateFeesPerGas() { return { maxFeePerGas: st.maxFee }; },
    async getBalance() { return st.eth; },
    async waitForTransactionReceipt() { if (o.receipt === 'timeout') throw Object.assign(new Error('timed out'), { name: 'WaitForTransactionReceiptTimeoutError' }); return { status: o.receipt === 'reverted' ? 'reverted' : 'success' }; }
  };
  const walletClient = { async writeContract(a) { if (o.write) throw o.write; st.sent.push(a); return '0x' + 'ab'.repeat(32); } };
  return { st, deps: { cfg, publicClient, walletClient, account: relayer, now: () => NOW } };
}
const rpcErr = (msg, code = -32000) => Object.assign(new Error('Request failed'), { shortMessage: 'failed', cause: Object.assign(new Error(msg), { code, details: msg }) });

test('verify: a correct authorization passes; the payer is recovered', async () => {
  const { deps } = chain();
  assert.deepEqual(await check(await payment(), deps), { isValid: true, payer: payer.address });
});

test('verify: every refusal has a code', async () => {
  const { deps } = chain();
  const cases = [
    [await payment({ to: '0x' + '1'.repeat(40) }), 'pay_to_not_allowed'],
    [await payment({ value: '2000000' }), 'value_above_cap'],
    [await payment({ validBefore: String(NOW / 1000 + 5) }), 'invalid_exact_evm_payload_authorization_valid_before'],
    [await payment({ validAfter: String(NOW / 1000 + 60) }), 'invalid_exact_evm_payload_authorization_valid_after'],
    [await payment({ signer: privateKeyToAccount(generatePrivateKey()) }), 'invalid_exact_evm_payload_signature'],
    [await payment({ sigValue: '1' }), 'invalid_exact_evm_payload_signature'],
  ];
  for (const [body, code] of cases) assert.equal((await check(body, deps)).invalidReason, code, code);
  const p = await payment(); p.paymentRequirements.asset = '0x' + '2'.repeat(40);
  assert.equal((await check(p, deps)).invalidReason, 'unsupported_asset');
  const n = await payment(); n.paymentPayload.network = 'base';
  assert.equal((await check(n, deps)).invalidReason, 'invalid_network');
  const m = await payment(); m.paymentRequirements.payTo = '0x' + '3'.repeat(40);
  assert.equal((await check(m, deps)).invalidReason, 'invalid_exact_evm_payload_recipient_mismatch');
  const d = await payment(); d.paymentRequirements.extra.name = 'USD Coin';
  assert.equal((await check(d, deps)).invalidReason, 'invalid_eip712_domain');
  assert.equal((await check({}, deps)).invalidReason, 'invalid_payload');
  assert.equal((await check(await payment(), chain({ used: true }).deps)).invalidReason, 'authorization_used');
  assert.equal((await check(await payment(), chain({ usdc: 1n }).deps)).invalidReason, 'insufficient_funds');
  assert.equal((await check(await payment(), chain({ readsDown: true }).deps)).invalidReason, 'rpc_unavailable');
});

test('settle: success sends transferWithAuthorization once and returns the hash', async () => {
  const { st, deps } = chain();
  const r = await settle(await payment(), deps);
  assert.equal(r.status, 200);assert.equal(r.body.success, true);assert.match(r.body.transaction, /^0x(ab){32}$/);assert.equal(r.body.txHash, r.body.transaction);
  assert.equal(st.sent.length, 1);assert.equal(st.sent[0].functionName, 'transferWithAuthorization');assert.equal(st.sent[0].address, USDC);
  const [from, to, value] = st.sent[0].args;assert.equal(from, payer.address);assert.equal(to, PLATFORM);assert.equal(value, 20000n);
  assert.ok([27, 28].includes(st.sent[0].args[6]), 'v is 27/28');
});

test('settle: refusals before broadcast carry no transaction (x402 reads them as nothing sent)', async () => {
  for (const [o, code] of [
    [{ eth: 1n }, 'facilitator_out_of_gas'],
    [{ estimate: rpcErr('execution reverted: FiatTokenV2: authorization is used or canceled', 3) }, 'simulation_reverted'],
    [{ write: rpcErr('insufficient funds for gas * price + value') }, 'facilitator_out_of_gas'],
    [{ write: rpcErr('nonce too low') }, 'facilitator_busy'],
    [{ write: rpcErr('something else', -32603) }, 'send_rejected'],
  ]) {
    const { st, deps } = chain(o);
    const r = await settle(await payment(), deps);
    assert.equal(r.status, 200, code);assert.equal(r.body.success, false);assert.equal(r.body.errorReason, code);assert.equal(r.body.transaction, '', code + ': no transaction');
    if (o.eth || o.estimate) assert.equal(st.sent.length, 0, code + ': never sent');
  }
  // An invalid authorization is refused before any gas is estimated.
  const { st, deps } = chain();
  const r = await settle(await payment({ to: '0x' + '1'.repeat(40) }), deps);
  assert.equal(r.body.errorReason, 'pay_to_not_allowed');assert.equal(st.sent.length, 0);
});

test('settle: an unknown send fate is 502; broadcast-but-unconfirmed carries the hash', async () => {
  const t = await settle(await payment(), chain({ write: Object.assign(new Error('took too long'), { name: 'TimeoutError' }) }).deps);
  assert.equal(t.status, 502);assert.equal(t.body.errorReason, 'send_uncertain');
  const h = await settle(await payment(), chain({ write: Object.assign(new Error('socket hang up'), { name: 'HttpRequestError' }) }).deps);
  assert.equal(h.status, 502);
  const w = await settle(await payment(), chain({ receipt: 'timeout' }).deps);
  assert.equal(w.status, 200);assert.equal(w.body.errorReason, 'receipt_timeout');assert.match(w.body.transaction, /^0x/);
  const v = await settle(await payment(), chain({ receipt: 'reverted' }).deps);
  assert.equal(v.body.errorReason, 'transaction_reverted');assert.match(v.body.transaction, /^0x/);
});

test('classifySendError: only JSON-RPC answers count as rejected', () => {
  assert.deepEqual(classifySendError(rpcErr('insufficient funds for intrinsic transaction cost')), { rejected: true, reason: 'facilitator_out_of_gas' });
  assert.deepEqual(classifySendError(new Error('???')), { rejected: false, reason: 'send_uncertain' });
  assert.deepEqual(classifySendError(Object.assign(new Error('x'), { cause: Object.assign(new Error('t'), { name: 'TimeoutError', code: -1 }) })), { rejected: false, reason: 'send_uncertain' });
});

test('status: relayer balance, settles left, low-balance warning; routing', async () => {
  let s = await status(chain({ eth: 10n ** 16n, maxFee: 6_000_000n }).deps);
  assert.equal(s.ok, true);assert.equal(s.relayer, relayer.address);assert.equal(s.low_balance, false);assert.ok(Number(s.settles_left_estimate) > 1000);
  s = await status(chain({ eth: 10n ** 11n }).deps);assert.equal(s.low_balance, true);
  s = await status({ ...chain().deps, account: null });assert.equal(s.ok, false);assert.equal(s.error, 'relayer_not_configured');
  const { deps } = chain();
  const v = await handle(new Request('https://f/verify', { method: 'POST', body: JSON.stringify(await payment()) }), deps);
  assert.equal((await v.json()).isValid, true);
  const n = await handle(new Request('https://f/settle', { method: 'POST', body: JSON.stringify(await payment()) }), { ...deps, account: null });
  assert.equal((await n.json()).errorReason, 'relayer_not_configured');
  assert.equal((await handle(new Request('https://f/nope'), deps)).status, 404);
  assert.deepEqual((await (await handle(new Request('https://f/supported'), deps)).json()).kinds, [{ scheme: 'exact', network: 'base-sepolia' }]);
});

test('config: only valid addresses, https RPCs, numeric cap', () => {
  const c = configFrom({ ALLOWED_PAY_TO: `${PLATFORM}, not-an-address`, MAX_VALUE_ATOMIC: 'lots', RPC_URLS: 'http://insecure, https://ok.example' });
  assert.deepEqual([...c.allowedPayTo], [PLATFORM]);assert.equal(c.maxValue, 1_000_000n);assert.deepEqual(c.rpcs, ['https://ok.example']);
});

// ---- Slop Talk wallets as payees (2026-12-21, Jared: "Allow every wallet") ----
// A stand-in for x402-sub-agent-mcp's D1 (agent_wallets, as in its migration 0001), behind the D1 API the Worker uses.
function walletDb(rows, { down = false } = {}) {
  const db = new DatabaseSync(':memory:');
  db.exec("CREATE TABLE agent_wallets (id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, wallet_address TEXT NOT NULL, network TEXT NOT NULL, asset TEXT NOT NULL DEFAULT 'USDC', status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)");
  rows.forEach((r, i) => db.prepare('INSERT INTO agent_wallets VALUES (?,?,?,?,?,?,?,?)').run('w' + i, r.agent, r.addr, r.network || 'base-sepolia', r.asset || 'USDC', r.status || 'active', 't', 't'));
  const writes = [];
  return { writes, prepare(sql) { if (down) throw new Error('D1 unavailable'); if (!/^\s*SELECT/i.test(sql)) writes.push(sql); return { bind: (...a) => ({ first: async () => db.prepare(sql).get(...a) ?? null }) }; } };
}
const SLOP = '0x52f2f0d443585fe335b4253a55ca1cd5b2c1eff8', OTHER = '0x07e733df670746ddc0918fe17994087b6accd35e', OLD = '0xbb8e196a59a43dbbb60ec25320ea4e135e808dc7';
const ROWS = [{ agent: 'slop-chief-of-code-agent', addr: SLOP }, { agent: 'oauth-2b910ac9', addr: OTHER }, { agent: 'slop-old-agent', addr: OLD, status: 'archived' },
  { agent: 'slop-mainnet-agent', addr: '0x' + '9'.repeat(40), network: 'base' }];
const slopCfg = configFrom({ ALLOWED_PAY_TO: PLATFORM, MAX_VALUE_ATOMIC: '1000000', ALLOWED_AGENT_PREFIX: 'slop-' });

test('payees: any active Slop Talk wallet (slop- agent id) on Base Sepolia, plus the allow-list; nothing else', async () => {
  const db = walletDb(ROWS);
  const deps = { ...chain().deps, cfg: slopCfg, walletDb: db };
  assert.deepEqual(await payeeAllowed(PLATFORM, deps), { ok: true, via: 'allow_list' });
  assert.deepEqual(await payeeAllowed(SLOP, deps), { ok: true, via: 'agent_wallet' });
  assert.deepEqual(await payeeAllowed(SLOP.toUpperCase().replace('0X', '0x'), deps), { ok: true, via: 'agent_wallet' }, 'address case does not matter');
  assert.equal((await payeeAllowed(OTHER, deps)).ok, false, 'an x402 wallet that is not Slop Talk\'s');
  assert.equal((await payeeAllowed(OLD, deps)).ok, false, 'an archived Slop Talk wallet');
  assert.equal((await payeeAllowed('0x' + '9'.repeat(40), deps)).ok, false, 'a wallet on another network');
  assert.equal((await payeeAllowed('0x' + '1'.repeat(40), deps)).reason, 'pay_to_not_allowed');
  assert.deepEqual(db.writes, [], 'the wallet table is only read');
  // A full verify and settle to a Slop Talk wallet: paid once, to that wallet.
  const c = chain();const d2 = { ...c.deps, cfg: slopCfg, walletDb: db };
  assert.deepEqual(await check(await payment({ to: SLOP }), d2), { isValid: true, payer: payer.address });
  const r = await settle(await payment({ to: SLOP }), d2);
  assert.equal(r.body.success, true);assert.equal(c.st.sent.length, 1);assert.equal(c.st.sent[0].args[1].toLowerCase(), SLOP);
  // The cap still holds for Slop Talk wallets.
  assert.equal((await check(await payment({ to: SLOP, value: '2000000' }), d2)).invalidReason, 'value_above_cap');
});

test('payees: without the binding or the prefix, only the allow-list is paid; a failed read refuses (nothing sent)', async () => {
  const db = walletDb(ROWS);
  const noDb = { ...chain().deps, cfg: slopCfg, walletDb: null };
  assert.equal((await check(await payment({ to: SLOP }), noDb)).invalidReason, 'pay_to_not_allowed');
  const noPrefix = { ...chain().deps, cfg, walletDb: db };
  assert.equal((await check(await payment({ to: SLOP }), noPrefix)).invalidReason, 'pay_to_not_allowed');
  assert.equal(configFrom({ ALLOWED_AGENT_PREFIX: '%' }).agentPrefix, '', 'a prefix like % (match anything) is ignored');
  assert.equal(configFrom({ ALLOWED_AGENT_PREFIX: 'slop' }).agentPrefix, '', 'the prefix must end in -');
  assert.equal(configFrom({ ALLOWED_AGENT_PREFIX: 'slop-' }).agentPrefix, 'slop-');
  const c = chain();const down = { ...c.deps, cfg: slopCfg, walletDb: walletDb(ROWS, { down: true }) };
  assert.equal((await check(await payment({ to: SLOP }), down)).invalidReason, 'pay_to_lookup_failed');
  const r = await settle(await payment({ to: SLOP }), down);
  assert.equal(r.status, 200);assert.equal(r.body.success, false);assert.equal(r.body.transaction, '');assert.equal(c.st.sent.length, 0);
  // The allow-list still works when the table can't be read.
  assert.equal((await check(await payment(), down)).isValid, true);
});

test('payees: depsFromEnv binds X402_DB and status shows the prefix', async () => {
  const d = depsFromEnv({ ALLOWED_PAY_TO: PLATFORM, ALLOWED_AGENT_PREFIX: 'slop-', X402_DB: walletDb(ROWS) });
  assert.ok(d.walletDb);assert.equal(d.cfg.agentPrefix, 'slop-');
  const st = await status({ ...chain().deps, cfg: slopCfg, walletDb: walletDb(ROWS) });
  assert.equal(st.allowed_agent_prefix, 'slop-');assert.equal(st.agent_wallets_readable, true);
});
