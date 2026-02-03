/**
 * Web Worker for TBGDH tree computation.
 * Offloads DH key agreement from the main thread.
 * @module crypto/tbgdh-worker
 */

import { x25519 } from '@noble/curves/ed25519';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';

const P = '🌳 [TBGDHWorker]';
const log = (...a) => console.log(`%c${P}`, 'color: #a855f7; font-weight: bold', ...a);
const logOk = (...a) => console.log(`%c${P} ✓`, 'color: #22c55e; font-weight: bold', ...a);
const logErr = (...a) => console.error(`%c${P} ✗`, 'color: #ef4444; font-weight: bold', ...a);

/**
 * Compute DH shared secret between two x25519 keys.
 */
function computeDH(privateKey, publicKey) {
  return x25519.getSharedSecret(new Uint8Array(privateKey), new Uint8Array(publicKey));
}

/**
 * Derive intermediate key from DH result using HKDF.
 */
function deriveIntermediateKey(dhResult, info = 'TBGDH-intermediate') {
  return hkdf(sha256, dhResult, new Uint8Array(0), info, 32);
}

/**
 * Get public key from private key.
 */
function getPublicKey(privateKey) {
  return x25519.getPublicKey(new Uint8Array(privateKey));
}

/**
 * Compute a batch of DH operations for tree node computation.
 * Each operation: {privateKey, publicKey, nodeId}
 * Returns: [{nodeId, sharedSecret, derivedKey, publicKey}]
 */
function computeDHBatch(operations) {
  const results = new Array(operations.length);
  for (let i = 0; i < operations.length; i++) {
    const op = operations[i];
    try {
      const shared = computeDH(op.privateKey, op.publicKey);
      const derived = deriveIntermediateKey(shared, op.info || 'TBGDH-intermediate');
      const pub = getPublicKey(derived);
      results[i] = {
        nodeId: op.nodeId,
        sharedSecret: Array.from(shared),
        derivedKey: Array.from(derived),
        publicKey: Array.from(pub),
        error: null
      };
    } catch (e) {
      results[i] = { nodeId: op.nodeId, error: e.message };
    }
  }
  return results;
}

/**
 * Compute proxy branch DH for offline member.
 * Performs DH with the member's pre-key bundle.
 */
function computeProxyBranch(initiatorPrivate, memberPreKeys) {
  const results = {};
  try {
    if (memberPreKeys.signedPreKey) {
      results.signedDH = Array.from(computeDH(initiatorPrivate, memberPreKeys.signedPreKey));
    }
    if (memberPreKeys.oneTimePreKey) {
      results.oneTimeDH = Array.from(computeDH(initiatorPrivate, memberPreKeys.oneTimePreKey));
    }
    if (memberPreKeys.identityKey) {
      results.identityDH = Array.from(computeDH(initiatorPrivate, memberPreKeys.identityKey));
    }
    results.error = null;
  } catch (e) {
    results.error = e.message;
  }
  return results;
}

self.onmessage = (e) => {
  const { type, requestId, ...data } = e.data;
  const t0 = performance.now();

  try {
    switch (type) {
      case 'computeDHBatch': {
        log(`Computing ${data.operations.length} DH operations...`);
        const results = computeDHBatch(data.operations);
        logOk(`DH batch done in ${(performance.now() - t0).toFixed(1)}ms`);
        self.postMessage({ type: 'dhBatchResult', requestId, results });
        break;
      }
      case 'computeProxyBranch': {
        log(`Computing proxy branch for ${data.memberId}...`);
        const result = computeProxyBranch(
          new Uint8Array(data.initiatorPrivate),
          {
            signedPreKey: data.signedPreKey ? new Uint8Array(data.signedPreKey) : null,
            oneTimePreKey: data.oneTimePreKey ? new Uint8Array(data.oneTimePreKey) : null,
            identityKey: data.identityKey ? new Uint8Array(data.identityKey) : null
          }
        );
        logOk(`Proxy branch computed in ${(performance.now() - t0).toFixed(1)}ms`);
        self.postMessage({ type: 'proxyBranchResult', requestId, memberId: data.memberId, result });
        break;
      }
      case 'deriveGroupKey': {
        log('Deriving group key...');
        const rootSecret = computeDH(data.privateKey, data.publicKey);
        const groupKey = deriveIntermediateKey(rootSecret, 'TBGDH-group-key');
        logOk(`Group key derived in ${(performance.now() - t0).toFixed(1)}ms`);
        self.postMessage({
          type: 'groupKeyResult', requestId,
          groupKey: Array.from(groupKey),
          rootPublic: Array.from(getPublicKey(new Uint8Array(data.privateKey)))
        });
        break;
      }
      case 'ping':
        self.postMessage({ type: 'pong', requestId });
        break;
      default:
        self.postMessage({ type: 'error', requestId, error: `Unknown: ${type}` });
    }
  } catch (error) {
    logErr(`Task ${type} failed:`, error.message);
    self.postMessage({ type: 'error', requestId, error: error.message });
  }
};

log('Worker initialized and ready');