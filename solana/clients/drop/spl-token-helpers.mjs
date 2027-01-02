/**
 * Minimal SPL Token v1 instruction and account helpers built directly on @solana/web3.js.
 *
 * Replaces @solana/spl-token in the experimental localnet drop test client so the
 * dependency tree does not pull in vulnerable transitive bigint-buffer (GHSA-3gc7-fjrx-p6mg).
 * Uses only standard SPL Token v1 fixed-layout instruction encoding and Node Buffer BigInt
 * helpers; introduces zero custom cryptography and zero additional dependencies.
 */

import {
  Keypair,
  PublicKey,
  SYSVAR_RENT_PUBKEY,
  SystemProgram,
  Transaction,
  TransactionInstruction,
  sendAndConfirmTransaction,
} from "@solana/web3.js";

export const TOKEN_PROGRAM_ID = new PublicKey("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
export const MINT_SIZE = 82;
export const ACCOUNT_SIZE = 165;

const MAX_U64 = 0xffffffffffffffffn;

const TOKEN_INSTRUCTION = Object.freeze({
  InitializeMint: 0,
  InitializeAccount: 1,
  MintTo: 7,
  FreezeAccount: 10,
  ThawAccount: 11,
});

function assertValidU64(amount, label = "amount") {
  if (typeof amount !== "bigint" && !(typeof amount === "number" && Number.isSafeInteger(amount))) {
    throw new TypeError(`${label} must be a bigint or safe integer`);
  }
  const value = BigInt(amount);
  if (value < 0n || value > MAX_U64) {
    throw new RangeError(`${label} out of u64 range: ${value.toString()}`);
  }
  return value;
}

function assertValidDecimals(decimals) {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 255) {
    throw new RangeError(`decimals must be an integer in [0, 255], received ${decimals}`);
  }
}

function resolveAuthority(authority, multiSigners) {
  const isSignerObj = authority && typeof authority === "object" && "publicKey" in authority && "secretKey" in authority;
  const authorityPubkey = isSignerObj ? authority.publicKey : authority;
  if (!(authorityPubkey instanceof PublicKey)) {
    throw new TypeError("authority must be a Keypair/Signer or PublicKey");
  }
  const signers = multiSigners.length > 0 ? multiSigners : isSignerObj ? [authority] : [];
  return { authorityPubkey, signers };
}

function dedupeSigners(signers) {
  const seen = new Set();
  const out = [];
  for (const signer of signers) {
    const key = signer.publicKey.toBase58();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(signer);
    }
  }
  return out;
}

export function createInitializeMintInstruction(
  mint,
  decimals,
  mintAuthority,
  freezeAuthority = null,
  programId = TOKEN_PROGRAM_ID
) {
  assertValidDecimals(decimals);
  const data = Buffer.alloc(67);
  data.writeUInt8(TOKEN_INSTRUCTION.InitializeMint, 0);
  data.writeUInt8(decimals, 1);
  mintAuthority.toBuffer().copy(data, 2);
  if (freezeAuthority) {
    data.writeUInt8(1, 34);
    freezeAuthority.toBuffer().copy(data, 35);
  } else {
    data.writeUInt8(0, 34);
  }
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: mint, isSigner: false, isWritable: true },
      { pubkey: SYSVAR_RENT_PUBKEY, isSigner: false, isWritable: false },
    ],
    data,
  });
}

export function createInitializeAccountInstruction(
  account,
  mint,
  owner,
  programId = TOKEN_PROGRAM_ID
) {
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: account, isSigner: false, isWritable: true },
      { pubkey: mint, isSigner: false, isWritable: false },
      { pubkey: owner, isSigner: false, isWritable: false },
      { pubkey: SYSVAR_RENT_PUBKEY, isSigner: false, isWritable: false },
    ],
    data: Buffer.from([TOKEN_INSTRUCTION.InitializeAccount]),
  });
}

export function createMintToInstruction(
  mint,
  destination,
  authority,
  amount,
  multiSigners = [],
  programId = TOKEN_PROGRAM_ID
) {
  const value = assertValidU64(amount, "mintTo amount");
  const data = Buffer.alloc(9);
  data.writeUInt8(TOKEN_INSTRUCTION.MintTo, 0);
  data.writeBigUInt64LE(value, 1);
  const keys = [
    { pubkey: mint, isSigner: false, isWritable: true },
    { pubkey: destination, isSigner: false, isWritable: true },
    { pubkey: authority, isSigner: multiSigners.length === 0, isWritable: false },
    ...multiSigners.map((s) => ({ pubkey: s.publicKey, isSigner: true, isWritable: false })),
  ];
  return new TransactionInstruction({ programId, keys, data });
}

export function createFreezeAccountInstruction(
  account,
  mint,
  authority,
  multiSigners = [],
  programId = TOKEN_PROGRAM_ID
) {
  const keys = [
    { pubkey: account, isSigner: false, isWritable: true },
    { pubkey: mint, isSigner: false, isWritable: false },
    { pubkey: authority, isSigner: multiSigners.length === 0, isWritable: false },
    ...multiSigners.map((s) => ({ pubkey: s.publicKey, isSigner: true, isWritable: false })),
  ];
  return new TransactionInstruction({
    programId,
    keys,
    data: Buffer.from([TOKEN_INSTRUCTION.FreezeAccount]),
  });
}

export function createThawAccountInstruction(
  account,
  mint,
  authority,
  multiSigners = [],
  programId = TOKEN_PROGRAM_ID
) {
  const keys = [
    { pubkey: account, isSigner: false, isWritable: true },
    { pubkey: mint, isSigner: false, isWritable: false },
    { pubkey: authority, isSigner: multiSigners.length === 0, isWritable: false },
    ...multiSigners.map((s) => ({ pubkey: s.publicKey, isSigner: true, isWritable: false })),
  ];
  return new TransactionInstruction({
    programId,
    keys,
    data: Buffer.from([TOKEN_INSTRUCTION.ThawAccount]),
  });
}

export function unpackAccount(address, info, programId = TOKEN_PROGRAM_ID) {
  if (!info) {
    throw new Error(`TokenAccountNotFoundError: account ${address.toBase58()} does not exist`);
  }
  if (!info.owner.equals(programId)) {
    throw new Error(
      `TokenInvalidAccountOwnerError: expected owner ${programId.toBase58()}, got ${info.owner.toBase58()}`
    );
  }
  const data = Buffer.from(info.data);
  if (data.length !== ACCOUNT_SIZE) {
    throw new Error(
      `TokenInvalidAccountSizeError: expected ${ACCOUNT_SIZE} bytes, got ${data.length}`
    );
  }
  const state = data.readUInt8(108);
  if (state > 2) {
    throw new Error(`TokenInvalidAccountStateError: invalid SPL token account state ${state}`);
  }
  return {
    address,
    mint: new PublicKey(data.subarray(0, 32)),
    owner: new PublicKey(data.subarray(32, 64)),
    amount: data.readBigUInt64LE(64),
    state,
    isInitialized: state !== 0,
    isFrozen: state === 2,
  };
}

export async function createMint(
  connection,
  payer,
  mintAuthority,
  freezeAuthority,
  decimals,
  keypair = Keypair.generate(),
  confirmOptions,
  programId = TOKEN_PROGRAM_ID
) {
  const lamports = await connection.getMinimumBalanceForRentExemption(MINT_SIZE);
  const tx = new Transaction().add(
    SystemProgram.createAccount({
      fromPubkey: payer.publicKey,
      newAccountPubkey: keypair.publicKey,
      space: MINT_SIZE,
      lamports,
      programId,
    }),
    createInitializeMintInstruction(keypair.publicKey, decimals, mintAuthority, freezeAuthority, programId)
  );
  await sendAndConfirmTransaction(connection, tx, dedupeSigners([payer, keypair]), confirmOptions);
  return keypair.publicKey;
}

export async function createAccount(
  connection,
  payer,
  mint,
  owner,
  keypair = Keypair.generate(),
  confirmOptions,
  programId = TOKEN_PROGRAM_ID
) {
  if (!keypair || !keypair.publicKey || !keypair.secretKey) {
    throw new TypeError("createAccount requires an explicit Keypair for auxiliary token accounts");
  }
  const lamports = await connection.getMinimumBalanceForRentExemption(ACCOUNT_SIZE);
  const tx = new Transaction().add(
    SystemProgram.createAccount({
      fromPubkey: payer.publicKey,
      newAccountPubkey: keypair.publicKey,
      space: ACCOUNT_SIZE,
      lamports,
      programId,
    }),
    createInitializeAccountInstruction(keypair.publicKey, mint, owner, programId)
  );
  await sendAndConfirmTransaction(connection, tx, dedupeSigners([payer, keypair]), confirmOptions);
  return keypair.publicKey;
}

export async function mintTo(
  connection,
  payer,
  mint,
  destination,
  authority,
  amount,
  multiSigners = [],
  confirmOptions,
  programId = TOKEN_PROGRAM_ID
) {
  const { authorityPubkey, signers } = resolveAuthority(authority, multiSigners);
  const tx = new Transaction().add(
    createMintToInstruction(mint, destination, authorityPubkey, amount, multiSigners, programId)
  );
  return sendAndConfirmTransaction(connection, tx, dedupeSigners([payer, ...signers]), confirmOptions);
}

export async function freezeAccount(
  connection,
  payer,
  account,
  mint,
  authority,
  multiSigners = [],
  confirmOptions,
  programId = TOKEN_PROGRAM_ID
) {
  const { authorityPubkey, signers } = resolveAuthority(authority, multiSigners);
  const tx = new Transaction().add(
    createFreezeAccountInstruction(account, mint, authorityPubkey, multiSigners, programId)
  );
  return sendAndConfirmTransaction(connection, tx, dedupeSigners([payer, ...signers]), confirmOptions);
}

export async function thawAccount(
  connection,
  payer,
  account,
  mint,
  authority,
  multiSigners = [],
  confirmOptions,
  programId = TOKEN_PROGRAM_ID
) {
  const { authorityPubkey, signers } = resolveAuthority(authority, multiSigners);
  const tx = new Transaction().add(
    createThawAccountInstruction(account, mint, authorityPubkey, multiSigners, programId)
  );
  return sendAndConfirmTransaction(connection, tx, dedupeSigners([payer, ...signers]), confirmOptions);
}

export async function getAccount(
  connection,
  address,
  commitment,
  programId = TOKEN_PROGRAM_ID
) {
  const info = await connection.getAccountInfo(address, commitment);
  return unpackAccount(address, info, programId);
}
