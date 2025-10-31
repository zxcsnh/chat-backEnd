import { arrayBufferToBase64, pemToBase64, wrapPem } from './encoding';

export async function generateECDSAKeyPair() {
  return crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
}

export async function exportPublicKeyToPEM(publicKey) {
  const spki = await crypto.subtle.exportKey('spki', publicKey);
  const b64 = arrayBufferToBase64(spki);
  return wrapPem(b64, '-----BEGIN PUBLIC KEY-----', '-----END PUBLIC KEY-----');
}

export async function exportPrivateKeyToPEM(privateKey) {
  const pkcs8 = await crypto.subtle.exportKey('pkcs8', privateKey);
  const b64 = arrayBufferToBase64(pkcs8);
  return wrapPem(b64, '-----BEGIN PRIVATE KEY-----', '-----END PRIVATE KEY-----');
}

export async function importPublicKeyFromPEM(pem) {
  const b64 = pemToBase64(pem);
  const buf = Uint8Array.from(atob(b64), c => c.charCodeAt(0)).buffer;
  return crypto.subtle.importKey(
    'spki',
    buf,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify']
  );
}

export async function importPrivateKeyFromPEM(pem) {
  const b64 = pemToBase64(pem);
  const buf = Uint8Array.from(atob(b64), c => c.charCodeAt(0)).buffer;
  return crypto.subtle.importKey(
    'pkcs8',
    buf,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign']
  );
}

export async function signECDSA(privateKey, message) {
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    new TextEncoder().encode(message)
  );
  return arrayBufferToBase64(sig);
}

export async function verifyECDSA(publicKey, message, signatureBase64) {
  const ok = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    publicKey,
    Uint8Array.from(atob(signatureBase64), c => c.charCodeAt(0)).buffer,
    new TextEncoder().encode(message)
  );
  return ok;
}
