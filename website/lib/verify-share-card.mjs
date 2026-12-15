import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { shareCard } from './share-card.mjs';

export function verifyShareCard(bytes) {
  assert.ok(Buffer.isBuffer(bytes) && bytes.length >= 33 && bytes.length <= shareCard.maxBytes, 'Invalid share card size');
  assert.equal(bytes.subarray(0, 8).toString('hex'), '89504e470d0a1a0a', 'PNG signature');
  assert.equal(bytes.readUInt32BE(8), 13, 'IHDR size');
  assert.equal(bytes.toString('ascii', 12, 16), 'IHDR', 'PNG header');
  assert.equal(bytes.readUInt32BE(16), shareCard.width, 'PNG width');
  assert.equal(bytes.readUInt32BE(20), shareCard.height, 'PNG height');
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  assert.equal(sha256, shareCard.sha256, 'Share card digest');
  return { width: shareCard.width, height: shareCard.height, bytes: bytes.length, sha256 };
}
