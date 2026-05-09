/* eslint-disable no-undef */
import CryptoJS from 'crypto-js';

const P = 199n;
const G = 127n;

function modPow(base, exp, mod) {
  let result = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp % 2n === 1n) result = (result * base) % mod;
    exp = exp / 2n;
    base = (base * base) % mod;
  }
  return result;
}

export function computePublicValue(privateKey) {
  return Number(modPow(G, BigInt(privateKey), P));
}

export function computeSharedKey(otherPublicValue, myPrivateKey) {
  return Number(modPow(BigInt(otherPublicValue), BigInt(myPrivateKey), P));
}

export function buildAesKey(sharedKey) {
  const s = String(sharedKey);
  if (s.length === 1) {
    return (s + 'C').repeat(8);
  } else if (s.length === 2) {
    return (s + 'DD').repeat(4);
  } else {
    return ((s + 'F').repeat(6)).slice(0, 16);
  }
}

export function chunkMessage(message) {
  const chunks = [];
  for (let i = 0; i < message.length; i += 16) {
    let chunk = message.slice(i, i + 16);
    while (chunk.length < 16) chunk += '@';
    chunks.push(chunk);
  }
  return chunks;
}

export function encryptBlock(chunk, keyStr) {
  const key = CryptoJS.enc.Latin1.parse(keyStr);
  const iv = CryptoJS.lib.WordArray.create([]);
  const encrypted = CryptoJS.AES.encrypt(
    CryptoJS.enc.Latin1.parse(chunk),
    key,
    { iv, mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.NoPadding }
  );
  return encrypted.ciphertext.toString(CryptoJS.enc.Latin1);
}

export function decryptBlock(chunk, keyStr) {
  const key = CryptoJS.enc.Latin1.parse(keyStr);
  const ciphertext = CryptoJS.enc.Latin1.parse(chunk);
  const cipherParams = CryptoJS.lib.CipherParams.create({ ciphertext });
  const decrypted = CryptoJS.AES.decrypt(
    cipherParams,
    key,
    { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.NoPadding }
  );
  return decrypted.toString(CryptoJS.enc.Latin1);
}

export function removePadding(text) {
  return text.replace(/@+$/, '');
}