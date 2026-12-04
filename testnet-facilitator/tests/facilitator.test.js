// x402-testnet-facilitator: real EIP-3009 signatures from throwaway keys; the chain is faked so every path (refusals,
// gas, send errors, receipts) can be forced. The honesty contract: nothing broadcast => 200 + no transaction;
// broadcast => transaction hash; unknown => 502.
import test from 'node:test';
import assert from 'node:assert/strict';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { check, settle, status, handle, configFrom, classifySendError, USDC, CHAIN_ID } from '../worker.js';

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
