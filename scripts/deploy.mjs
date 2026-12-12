// Deploy ToolEffectAttestationRegistry with GenLayerJS.
//
// Usage:
//   npm install genlayer-js
//   GENLAYER_PRIVATE_KEY=0x... node scripts/deploy.mjs
//   GENLAYER_KEY_FILE=/path/to/key node scripts/deploy.mjs
//   GENLAYER_NETWORK=testnetBradbury GENLAYER_PRIVATE_KEY=0x... node scripts/deploy.mjs
//
// The private key is read from the environment or a key file and is never
// printed. Default network is Studionet.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createAccount, createClient } from 'genlayer-js';
import { studionet, testnetBradbury } from 'genlayer-js/chains';

const here = path.dirname(fileURLToPath(import.meta.url));
const contractPath = path.join(
  here,
  '..',
  'contracts',
  'tool_effect_attestation.py',
);
const code = fs.readFileSync(contractPath, 'utf8');

let privateKey = process.env.GENLAYER_PRIVATE_KEY;
if (!privateKey && process.env.GENLAYER_KEY_FILE) {
  privateKey = fs.readFileSync(process.env.GENLAYER_KEY_FILE, 'utf8').trim();
}
if (!privateKey) {
  console.error(
    'Set GENLAYER_PRIVATE_KEY or GENLAYER_KEY_FILE before deploying.',
  );
  process.exit(2);
}
if (!privateKey.startsWith('0x')) privateKey = '0x' + privateKey;

const network = process.env.GENLAYER_NETWORK || 'studionet';
const chain = network === 'testnetBradbury' ? testnetBradbury : studionet;
const account = createAccount(privateKey);
const client = createClient({ chain, account });

console.log(
  JSON.stringify(
    { network, deployer: account.address, contractBytes: code.length },
    null,
    2,
  ),
);

const quote = await client.estimateTransactionFees({ rotations: [5n] });
const feeValue = BigInt(quote.feeValue ?? quote.fee ?? 0);
const maxFeeGen = Number(process.env.GENLAYER_MAX_FEE_GEN || '0.25');
const maxFee = BigInt(Math.round(maxFeeGen * 1e18));
console.log(
  JSON.stringify(
    { feeQuoteGen: Number(feeValue) / 1e18, maxFeeGen },
    null,
    2,
  ),
);
if (feeValue > maxFee) {
  console.error('Fee quote exceeds cap; refusing to deploy.');
  process.exit(1);
}

const hash = await client.deployContract({
  account,
  code,
  args: [],
  leaderOnly: false,
  consensusMaxRotations: 5,
  fees: quote,
});
console.log('Deploy transaction: ' + hash);

const receipt = await client.waitForTransactionReceipt({ hash });
console.log(
  JSON.stringify(
    {
      hash,
      status: receipt.status,
      contractAddress:
        receipt.contractAddress || receipt.recipient || receipt.to || null,
    },
    null,
    2,
  ),
);
