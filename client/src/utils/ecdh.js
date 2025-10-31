import { arrayBufferToBase64, base64ToArrayBuffer } from './encoding';
import { importAESKeyRawBase64 } from './aes';

export async function generateECDHKeyPair() {
  return crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveKey', 'deriveBits']
  );
}

export async function exportECDHPublicKeyRawBase64(publicKey) {
  const raw = await crypto.subtle.exportKey('raw', publicKey);
  return arrayBufferToBase64(raw);
}

export async function importECDHPublicKeyRawBase64(b64) {
  const raw = base64ToArrayBuffer(b64);
  return crypto.subtle.importKey(
    'raw',
    raw,
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    []
  );
}

export async function deriveAESKeyFromECDH(myPrivateKey, theirPublicKey) {
  const bits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: theirPublicKey },
    myPrivateKey,
    256
  );
  const b64 = arrayBufferToBase64(bits);
  return importAESKeyRawBase64(b64);
}
