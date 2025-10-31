import { strToBytes } from './encoding';

export async function importHMACKeyRaw(rawBytes) {
  return crypto.subtle.importKey(
    'raw',
    rawBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

export async function importAESKeyRaw(rawBytes) {
  return crypto.subtle.importKey('raw', rawBytes, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
}

export async function hmacToBytes(key, data) {
  const msg = typeof data === 'string' ? strToBytes(data) : data;
  const sig = await crypto.subtle.sign('HMAC', key, msg);
  return new Uint8Array(sig);
}

export async function kdfChainStep(chainKey) {
  const mkBytes = await hmacToBytes(chainKey, strToBytes('mk'));
  const ckBytes = await hmacToBytes(chainKey, strToBytes('ck'));
  const messageKey = await importAESKeyRaw(mkBytes.buffer);
  const nextChainKey = await importHMACKeyRaw(ckBytes.buffer);
  return { messageKey, nextChainKey };
}

export async function kdfRoot(rootKey, dhBytes) {
  const newRootBytes = await hmacToBytes(rootKey, dhBytes);
  const newRootKey = await importHMACKeyRaw(newRootBytes.buffer);
  return newRootKey;
}

export async function deriveChainsFromRoot(rootKey, roleLabel) {
  const sendSeed = await hmacToBytes(rootKey, strToBytes(`ck:send:${roleLabel}`));
  const recvSeed = await hmacToBytes(rootKey, strToBytes(`ck:recv:${roleLabel}`));
  const sendCK = await importHMACKeyRaw(sendSeed.buffer);
  const recvCK = await importHMACKeyRaw(recvSeed.buffer);
  return { sendCK, recvCK };
}
