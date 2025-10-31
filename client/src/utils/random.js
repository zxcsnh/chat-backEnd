import { arrayBufferToBase64 } from './encoding';

export async function randomBytesToBase64(length) {
  const randomBytes = new Uint8Array(length);
  crypto.getRandomValues(randomBytes);
  return arrayBufferToBase64(randomBytes);
}
