import { arrayBufferToBase64 } from './encoding';

export async function sha256Base64(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return arrayBufferToBase64(digest);
}
