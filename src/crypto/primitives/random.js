/**
 * Single source of randomness (WebCrypto `getRandomValues` via noble).
 * @module crypto/primitives/random
 */
import { randomBytes } from '@noble/hashes/utils';
export { randomBytes };