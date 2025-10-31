import { arrayBufferToBase64, bytesToBase64, strToBytes, base64ToArrayBuffer, base64ToBytes } from './encoding';

export async function generateAESKey() {
  return crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

export async function exportAESKeyRawBase64(key) {
  const raw = await crypto.subtle.exportKey('raw', key);
  return arrayBufferToBase64(raw);
}

export async function importAESKeyRawBase64(b64) {
  const raw = base64ToArrayBuffer(b64);
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
}

export async function exportAESKeyJWK(key) {
  const jwk = await crypto.subtle.exportKey('jwk', key);
  return jwk;
}

export async function importAESKeyJWK(jwk) {
  return crypto.subtle.importKey('jwk', jwk, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
}

export async function encryptAESGCM(key, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128 },
    key,
    strToBytes(plaintext)
  );
  return {
    cipherBase64: arrayBufferToBase64(cipher),
    ivBase64: bytesToBase64(iv),
  };
}

export async function decryptAESGCM(key, cipherBase64, ivBase64) {
  const iv = base64ToBytes(ivBase64);
  const plainBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, tagLength: 128 },
    key,
    base64ToArrayBuffer(cipherBase64)
  );
  return new TextDecoder().decode(new Uint8Array(plainBuf));
}
