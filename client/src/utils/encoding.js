// Text/Bytes/Base64/PEM helpers

const _enc = new TextEncoder();
const _dec = new TextDecoder();

export function strToBytes(str) {
  return _enc.encode(str);
}

export function bytesToStr(bytes) {
  return _dec.decode(bytes);
}

export function bytesToBase64(bytes) {
  if (typeof btoa === 'function') {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  return Buffer.from(bytes).toString('base64');
}

export function base64ToBytes(b64) {
  if (typeof atob === 'function') {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

export function arrayBufferToBase64(buf) {
  return bytesToBase64(new Uint8Array(buf));
}

export function base64ToArrayBuffer(b64) {
  return base64ToBytes(b64).buffer;
}

export function wrapPem(b64, header, footer) {
  const body = b64.match(/.{1,64}/g)?.join('\n') || b64;
  return `${header}\n${body}\n${footer}`;
}

export function pemToBase64(pem) {
  return pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
}

export const CryptoUtils = {
  strToBytes,
  bytesToStr,
  bytesToBase64,
  base64ToBytes,
  arrayBufferToBase64,
  base64ToArrayBuffer,
  pemToBase64,
  wrapPem,
};
