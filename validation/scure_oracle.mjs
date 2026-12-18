import { readFileSync } from "node:fs";
import { entropyToMnemonic, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";

const input = JSON.parse(readFileSync(0, "utf8"));
const result = { generate: [], validate: [] };

for (const hex of input.generate) {
  try {
    if (!/^(?:[0-9a-fA-F]{2})*$/.test(hex)) {
      throw new Error("invalid hex entropy");
    }
    const entropy = Uint8Array.from(Buffer.from(hex, "hex"));
    result.generate.push({
      ok: true,
      mnemonic: entropyToMnemonic(entropy, wordlist),
    });
  } catch (err) {
    result.generate.push({ ok: false, error: String(err.message ?? err) });
  }
}

for (const mnemonic of input.validate) {
  try {
    result.validate.push({
      ok: true,
      valid: validateMnemonic(mnemonic, wordlist),
    });
  } catch (err) {
    result.validate.push({ ok: false, error: String(err.message ?? err) });
  }
}

process.stdout.write(JSON.stringify(result));
