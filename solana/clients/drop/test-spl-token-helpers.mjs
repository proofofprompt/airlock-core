import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Keypair, PublicKey, SYSVAR_RENT_PUBKEY } from "@solana/web3.js";
import {
  ACCOUNT_SIZE,
  MINT_SIZE,
  TOKEN_PROGRAM_ID,
  createFreezeAccountInstruction,
  createInitializeAccountInstruction,
  createInitializeMintInstruction,
  createMintToInstruction,
  createThawAccountInstruction,
  getAccount,
  unpackAccount,
} from "./spl-token-helpers.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test("TOKEN_PROGRAM_ID and account sizes match canonical SPL Token v1 constants", () => {
  assert.equal(TOKEN_PROGRAM_ID.toBase58(), "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
  assert.equal(MINT_SIZE, 82);
  assert.equal(ACCOUNT_SIZE, 165);
});

test("createInitializeMintInstruction encodes exact 67-byte SPL Token v1 layout (with and without freezeAuthority)", () => {
  const mint = Keypair.generate().publicKey;
  const mintAuth = Keypair.generate().publicKey;
  const freezeAuth = Keypair.generate().publicKey;

  const ixWithFreeze = createInitializeMintInstruction(mint, 6, mintAuth, freezeAuth);
  assert.equal(ixWithFreeze.programId.toBase58(), TOKEN_PROGRAM_ID.toBase58());
  assert.equal(ixWithFreeze.keys.length, 2);
  assert.deepEqual(ixWithFreeze.keys[0], { pubkey: mint, isSigner: false, isWritable: true });
  assert.deepEqual(ixWithFreeze.keys[1], { pubkey: SYSVAR_RENT_PUBKEY, isSigner: false, isWritable: false });
  assert.equal(ixWithFreeze.data.length, 67);
  assert.equal(ixWithFreeze.data[0], 0);
  assert.equal(ixWithFreeze.data[1], 6);
  assert.ok(ixWithFreeze.data.subarray(2, 34).equals(mintAuth.toBuffer()));
  assert.equal(ixWithFreeze.data[34], 1);
  assert.ok(ixWithFreeze.data.subarray(35, 67).equals(freezeAuth.toBuffer()));

  const ixNoFreeze = createInitializeMintInstruction(mint, 9, mintAuth, null);
  assert.equal(ixNoFreeze.data.length, 67);
  assert.equal(ixNoFreeze.data[1], 9);
  assert.equal(ixNoFreeze.data[34], 0);
  assert.ok(ixNoFreeze.data.subarray(35, 67).equals(Buffer.alloc(32)));

  assert.throws(() => createInitializeMintInstruction(mint, -1, mintAuth, null), RangeError);
  assert.throws(() => createInitializeMintInstruction(mint, 256, mintAuth, null), RangeError);
});

test("createInitializeAccountInstruction encodes exact 1-byte SPL Token v1 layout", () => {
  const account = Keypair.generate().publicKey;
  const mint = Keypair.generate().publicKey;
  const owner = Keypair.generate().publicKey;
  const ix = createInitializeAccountInstruction(account, mint, owner);
  assert.equal(ix.programId.toBase58(), TOKEN_PROGRAM_ID.toBase58());
  assert.deepEqual(ix.data, Buffer.from([1]));
  assert.equal(ix.keys.length, 4);
  assert.deepEqual(ix.keys[0], { pubkey: account, isSigner: false, isWritable: true });
  assert.deepEqual(ix.keys[1], { pubkey: mint, isSigner: false, isWritable: false });
  assert.deepEqual(ix.keys[2], { pubkey: owner, isSigner: false, isWritable: false });
  assert.deepEqual(ix.keys[3], { pubkey: SYSVAR_RENT_PUBKEY, isSigner: false, isWritable: false });
});

test("createMintToInstruction encodes exact 9-byte u64 LE layout and rejects out-of-range amounts", () => {
  const mint = Keypair.generate().publicKey;
  const dest = Keypair.generate().publicKey;
  const auth = Keypair.generate().publicKey;

  const ix = createMintToInstruction(mint, dest, auth, 7_500_000n);
  assert.equal(ix.data.length, 9);
  assert.equal(ix.data[0], 7);
  assert.equal(ix.data.readBigUInt64LE(1), 7_500_000n);
  assert.equal(ix.keys[2].isSigner, true);

  const ixMax = createMintToInstruction(mint, dest, auth, 0xffffffffffffffffn);
  assert.equal(ixMax.data.readBigUInt64LE(1), 0xffffffffffffffffn);

  const ms1 = Keypair.generate();
  const ixMulti = createMintToInstruction(mint, dest, auth, 1n, [ms1]);
  assert.equal(ixMulti.keys[2].isSigner, false);
  assert.deepEqual(ixMulti.keys[3], { pubkey: ms1.publicKey, isSigner: true, isWritable: false });

  assert.throws(() => createMintToInstruction(mint, dest, auth, -1n), RangeError);
  assert.throws(() => createMintToInstruction(mint, dest, auth, 1n << 64n), RangeError);
  assert.throws(() => createMintToInstruction(mint, dest, auth, "100"), TypeError);
});

test("createFreezeAccountInstruction and createThawAccountInstruction encode tags 10 and 11", () => {
  const account = Keypair.generate().publicKey;
  const mint = Keypair.generate().publicKey;
  const auth = Keypair.generate().publicKey;

  const freezeIx = createFreezeAccountInstruction(account, mint, auth);
  assert.deepEqual(freezeIx.data, Buffer.from([10]));
  assert.equal(freezeIx.keys.length, 3);
  assert.deepEqual(freezeIx.keys[0], { pubkey: account, isSigner: false, isWritable: true });
  assert.deepEqual(freezeIx.keys[1], { pubkey: mint, isSigner: false, isWritable: false });
  assert.deepEqual(freezeIx.keys[2], { pubkey: auth, isSigner: true, isWritable: false });

  const thawIx = createThawAccountInstruction(account, mint, auth);
  assert.deepEqual(thawIx.data, Buffer.from([11]));
  assert.equal(thawIx.keys.length, 3);
});

test("unpackAccount and getAccount decode 165-byte SPL Token accounts and fail closed on invalid inputs", async () => {
  const address = Keypair.generate().publicKey;
  const mint = Keypair.generate().publicKey;
  const owner = Keypair.generate().publicKey;

  const raw = Buffer.alloc(ACCOUNT_SIZE);
  mint.toBuffer().copy(raw, 0);
  owner.toBuffer().copy(raw, 32);
  raw.writeBigUInt64LE(7_500_000n, 64);
  raw.writeUInt8(1, 108); // Initialized

  const mockConnection = {
    async getAccountInfo(pubkey, commitment) {
      assert.equal(pubkey.toBase58(), address.toBase58());
      assert.equal(commitment, "confirmed");
      return { owner: TOKEN_PROGRAM_ID, data: raw };
    },
  };

  const decoded = await getAccount(mockConnection, address, "confirmed", TOKEN_PROGRAM_ID);
  assert.equal(decoded.mint.toBase58(), mint.toBase58());
  assert.equal(decoded.owner.toBase58(), owner.toBase58());
  assert.equal(decoded.amount, 7_500_000n);
  assert.equal(decoded.isInitialized, true);
  assert.equal(decoded.isFrozen, false);

  raw.writeUInt8(2, 108); // Frozen
  const frozen = unpackAccount(address, { owner: TOKEN_PROGRAM_ID, data: raw });
  assert.equal(frozen.isFrozen, true);

  // Fail-closed checks
  assert.throws(() => unpackAccount(address, null), /TokenAccountNotFoundError/);
  assert.throws(
    () => unpackAccount(address, { owner: Keypair.generate().publicKey, data: raw }),
    /TokenInvalidAccountOwnerError/
  );
  assert.throws(
    () => unpackAccount(address, { owner: TOKEN_PROGRAM_ID, data: Buffer.alloc(164) }),
    /TokenInvalidAccountSizeError/
  );
  raw.writeUInt8(3, 108);
  assert.throws(
    () => unpackAccount(address, { owner: TOKEN_PROGRAM_ID, data: raw }),
    /TokenInvalidAccountStateError/
  );
});

test("drop client package and lockfile contain zero references to @solana/spl-token or bigint-buffer", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "package.json"), "utf8"));
  assert.equal(pkg.dependencies["@solana/spl-token"], undefined);
  const lockText = fs.readFileSync(path.join(__dirname, "package-lock.json"), "utf8");
  assert.equal(lockText.includes("bigint-buffer"), false, "bigint-buffer must not appear in package-lock.json");
  assert.equal(lockText.includes("@solana/spl-token"), false, "@solana/spl-token must not appear in package-lock.json");
  const testLocalText = fs.readFileSync(path.join(__dirname, "test-local.mjs"), "utf8");
  assert.equal(testLocalText.includes("@solana/spl-token"), false, "test-local.mjs must not import @solana/spl-token");
});
