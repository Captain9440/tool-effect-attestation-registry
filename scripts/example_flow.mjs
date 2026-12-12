// Register and attest the example read-only tool against a deployed registry.
//
// Usage:
//   CONTRACT_ADDRESS=0x... GENLAYER_KEY_FILE=/path/to/key \
//     node scripts/example_flow.mjs
//   SKIP_REGISTER=1 TOOL_ID=1 ... node scripts/example_flow.mjs
//
// The private key is read from the environment or a key file and is never
// printed. Default network is Studionet.
import fs from 'node:fs';
import { createAccount, createClient } from 'genlayer-js';
import { studionet, testnetBradbury } from 'genlayer-js/chains';

const contractAddress = process.env.CONTRACT_ADDRESS;
if (!contractAddress) {
  console.error('Set CONTRACT_ADDRESS to the deployed registry address.');
  process.exit(2);
}
const specUrl =
  process.env.SPEC_URL ||
  'https://raw.githubusercontent.com/Captain9440/tool-effect-attestation-registry/main/examples/example_tool_spec.md';
const toolName = process.env.TOOL_NAME || 'Public Weather Lookup';
const toolId = BigInt(process.env.TOOL_ID || '1');

let privateKey = process.env.GENLAYER_PRIVATE_KEY;
if (!privateKey && process.env.GENLAYER_KEY_FILE) {
  privateKey = fs.readFileSync(process.env.GENLAYER_KEY_FILE, 'utf8').trim();
}
if (!privateKey) {
  console.error('Set GENLAYER_PRIVATE_KEY or GENLAYER_KEY_FILE.');
  process.exit(2);
}
if (!privateKey.startsWith('0x')) privateKey = '0x' + privateKey;

const network = process.env.GENLAYER_NETWORK || 'studionet';
const chain = network === 'testnetBradbury' ? testnetBradbury : studionet;
const account = createAccount(privateKey);
const client = createClient({ chain, account });

function show(label, value) {
  console.log(
    label +
      ' ' +
      JSON.stringify(
        value,
        (_key, item) => (typeof item === 'bigint' ? item.toString() : item),
        2,
      ),
  );
}

async function write(functionName, args) {
  const quote = await client.estimateTransactionFeesForWrite({
    account,
    address: contractAddress,
    functionName,
    args,
    rotations: [5n],
  });
  const feeValue = BigInt(quote.feeValue ?? quote.fee ?? 0);
  const maxFeeGen = Number(process.env.GENLAYER_MAX_FEE_GEN || '0.25');
  if (feeValue > BigInt(Math.round(maxFeeGen * 1e18))) {
    throw new Error(
      `${functionName} fee quote ${Number(feeValue) / 1e18} GEN exceeds cap ${maxFeeGen}`,
    );
  }
  const hash = await client.writeContract({
    account,
    address: contractAddress,
    functionName,
    args,
    leaderOnly: false,
    consensusMaxRotations: 5,
    fees: quote,
  });
  console.log(`${functionName} transaction: ${hash}`);
  const receipt = await client.waitForTransactionReceipt({ hash });
  show(`${functionName} receipt`, { hash, status: receipt.status });
  return hash;
}

async function read(functionName, args) {
  const value = await client.readContract({
    address: contractAddress,
    functionName,
    args,
  });
  show(functionName, value);
  return value;
}

show('flow', {
  network,
  contractAddress,
  account: account.address,
  specUrl,
  toolId: toolId.toString(),
});
await read('get_limits', []);

if (!process.env.SKIP_REGISTER) {
  await write('register_tool', [
    toolName,
    specUrl,
    'READ_ONLY',
    'PUBLIC',
    'NONE',
  ]);
}
await read('get_tool', [toolId]);
await write('attest_tool', [toolId]);
const tool = await read('get_tool', [toolId]);
// Check indexes are 1-based: the latest check is check_count.
const checkIndex = BigInt(tool.check_count ?? tool.checkCount ?? 0);
if (checkIndex > 0n) await read('get_check', [toolId, checkIndex]);
await read('is_safe_for', [toolId, 'READ_ONLY', 'PUBLIC', 'NONE']);
