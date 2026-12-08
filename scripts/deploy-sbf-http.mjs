#!/usr/bin/env node
/**
 * Pure-HTTP Solana BPF Loader v3 (BPFLoaderUpgradeable) deployer using curlFetch
 * (zero WebSockets, zero TPU UDP, zero batch-RPC calls that public RPCs 403).
 *
 * Supports resumable buffer writes and `--close-buffer` rent recovery.
 */

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const solRequire = createRequire(path.join(ROOT, 'server', 'package.json'));

const {
  ComputeBudgetProgram,
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  SYSVAR_CLOCK_PUBKEY,
  SYSVAR_RENT_PUBKEY,
  SystemProgram,
  Transaction,
  TransactionInstruction,
} = solRequire('@solana/web3.js');

const BPF_LOADER_UPGRADEABLE_ID = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');
const BUFFER_METADATA_SIZE = 37;
const PROGRAM_ACCOUNT_SIZE = 36;
const CHUNK_SIZE = 900;

function getArg(flag, fallback = null) {
  const idx = process.argv.indexOf(flag);
  if (idx === -1 || idx + 1 >= process.argv.length) return fallback;
  return process.argv[idx + 1];
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function makeCurlFetch() {
  return (url, options = {}) =>
    new Promise((resolve, reject) => {
      const method = options.method || 'GET';
      const args = ['-sS', '--max-time', '35', '-X', method, '-w', '\n%{http_code}'];
      const headers = options.headers || {};
      for (const [k, v] of Object.entries(headers)) {
        if (v !== undefined && v !== null) args.push('-H', `${k}: ${v}`);
      }
      if (options.body !== undefined && options.body !== null) {
        args.push('--data-binary', '@-');
      }
      args.push(String(url));
      const c = spawn('curl', args, { stdio: ['pipe', 'pipe', 'pipe'] });
      const out = [];
      const err = [];
      c.stdout.on('data', (d) => out.push(d));
      c.stderr.on('data', (d) => err.push(d));
      c.on('error', reject);
      c.on('close', (code) => {
        if (code !== 0) return reject(new Error(`curl ${code}: ${Buffer.concat(err).toString().trim()}`));
        const s = Buffer.concat(out).toString('utf8');
        const nl = s.lastIndexOf('\n');
        const status = Number(s.slice(nl + 1).trim()) || 0;
        const body = nl >= 0 ? s.slice(0, nl) : s;
        resolve({
          ok: status >= 200 && status < 300,
          status,
          statusText: String(status),
          headers: new Map([['content-type', 'application/json']]),
          text: async () => body,
          json: async () => JSON.parse(body),
        });
      });
      if (options.body !== undefined && options.body !== null) {
        c.stdin.write(typeof options.body === 'string' ? options.body : Buffer.from(options.body));
      }
      c.stdin.end();
    });
}

async function sendConfirm(conn, payer, extraSigners, ixs, getBh, { isLocal = false } = {}) {
  for (let attempt = 1; attempt <= 6; attempt++) {
    const bh = await getBh(attempt > 1);
    const tx = new Transaction({ feePayer: payer.publicKey, recentBlockhash: bh.blockhash });
    for (const ix of ixs) tx.add(ix);
    tx.sign(payer, ...extraSigners);
    const raw = tx.serialize();
    let sig;
    try {
      sig = await conn.sendRawTransaction(raw, {
        skipPreflight: false,
        preflightCommitment: 'confirmed',
        maxRetries: 0,
      });
    } catch (err) {
      const m = String(err?.message || err);
      if (m.includes('429') || m.includes('Blockhash') || m.includes('blockhash') || m.includes('curl')) {
        await sleep(500 * attempt);
        continue;
      }
      throw err;
    }

    const t0 = Date.now();
    let lastRebroadcast = t0;
    const maxWait = isLocal ? 20_000 : 45_000;
    while (Date.now() - t0 < maxWait) {
      await sleep(isLocal ? 250 : 750);
      let resp;
      try {
        resp = await conn.getSignatureStatuses([sig]);
      } catch {
        continue;
      }
      const st = resp?.value?.[0];
      if (st) {
        if (st.err) throw new Error(`Tx ${sig} failed: ${JSON.stringify(st.err)}`);
        if (st.confirmationStatus === 'confirmed' || st.confirmationStatus === 'finalized') {
          return sig;
        }
      }
      if (Date.now() - lastRebroadcast > (isLocal ? 1500 : 3000)) {
        lastRebroadcast = Date.now();
        try {
          await conn.sendRawTransaction(raw, { skipPreflight: true, maxRetries: 0 });
        } catch {
          // ignore
        }
      }
    }
    console.warn(`  [retry ${attempt}/6] tx ${sig.slice(0, 12)}... timed out; refreshing blockhash`);
  }
  throw new Error('Failed to confirm tx after 6 attempts');
}

function ixInitBuffer(bufferPk, authorityPk) {
  const data = Buffer.alloc(4);
  data.writeUInt32LE(0, 0);
  return new TransactionInstruction({
    programId: BPF_LOADER_UPGRADEABLE_ID,
    keys: [
      { pubkey: bufferPk, isSigner: false, isWritable: true },
      { pubkey: authorityPk, isSigner: false, isWritable: false },
    ],
    data,
  });
}

function ixWrite(bufferPk, authorityPk, offset, bytes) {
  const data = Buffer.alloc(4 + 4 + 8 + bytes.length);
  data.writeUInt32LE(1, 0);
  data.writeUInt32LE(offset, 4);
  data.writeBigUInt64LE(BigInt(bytes.length), 8);
  bytes.copy(data, 16);
  return new TransactionInstruction({
    programId: BPF_LOADER_UPGRADEABLE_ID,
    keys: [
      { pubkey: bufferPk, isSigner: false, isWritable: true },
      { pubkey: authorityPk, isSigner: true, isWritable: false },
    ],
    data,
  });
}

function ixDeployWithMaxDataLen(payerPk, programDataPk, programPk, bufferPk, authorityPk, maxDataLen) {
  const data = Buffer.alloc(12);
  data.writeUInt32LE(2, 0);
  data.writeBigUInt64LE(BigInt(maxDataLen), 4);
  return new TransactionInstruction({
    programId: BPF_LOADER_UPGRADEABLE_ID,
    keys: [
      { pubkey: payerPk, isSigner: true, isWritable: true },
      { pubkey: programDataPk, isSigner: false, isWritable: true },
      { pubkey: programPk, isSigner: false, isWritable: true },
      { pubkey: bufferPk, isSigner: false, isWritable: true },
      { pubkey: SYSVAR_RENT_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SYSVAR_CLOCK_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: authorityPk, isSigner: true, isWritable: false },
    ],
    data,
  });
}

function ixUpgrade(programDataPk, programPk, bufferPk, spillPk, authorityPk) {
  const data = Buffer.alloc(4);
  data.writeUInt32LE(3, 0);
  return new TransactionInstruction({
    programId: BPF_LOADER_UPGRADEABLE_ID,
    keys: [
      { pubkey: programDataPk, isSigner: false, isWritable: true },
      { pubkey: programPk, isSigner: false, isWritable: true },
      { pubkey: bufferPk, isSigner: false, isWritable: true },
      { pubkey: spillPk, isSigner: false, isWritable: true },
      { pubkey: SYSVAR_RENT_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SYSVAR_CLOCK_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: authorityPk, isSigner: true, isWritable: false },
    ],
    data,
  });
}

function ixExtendProgram(programDataPk, programPk, payerPk, additionalBytes) {
  const data = Buffer.alloc(8);
  data.writeUInt32LE(6, 0);
  data.writeUInt32LE(additionalBytes, 4);
  return new TransactionInstruction({
    programId: BPF_LOADER_UPGRADEABLE_ID,
    keys: [
      { pubkey: programDataPk, isSigner: false, isWritable: true },
      { pubkey: programPk, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: payerPk, isSigner: true, isWritable: true },
    ],
    data,
  });
}

function ixClose(accountPk, recipientPk, authorityPk) {
  const data = Buffer.alloc(4);
  data.writeUInt32LE(5, 0);
  return new TransactionInstruction({
    programId: BPF_LOADER_UPGRADEABLE_ID,
    keys: [
      { pubkey: accountPk, isSigner: false, isWritable: true },
      { pubkey: recipientPk, isSigner: false, isWritable: true },
      { pubkey: authorityPk, isSigner: true, isWritable: false },
    ],
    data,
  });
}

async function main() {
  const rpcUrl = getArg('--rpc', 'http://127.0.0.1:8899');
  const keypairPath = getArg('--keypair');
  const programKeypairPath = getArg('--program-id');
  const soPath = getArg('--so');
  const bufferKeypairFile = getArg('--buffer-file', '/tmp/pq_deploy_buffer.json');
  const closeBufferOnly = process.argv.includes('--close-buffer');
  const upgradeMode = process.argv.includes('--upgrade');
  const isLocal = rpcUrl.includes('127.0.0.1') || rpcUrl.includes('localhost');
  const useCurl = !isLocal && Boolean(process.env.HTTPS_PROXY || process.env.HTTP_PROXY || process.env.https_proxy);
  const priorityFee = Number(getArg('--priority-fee', isLocal ? '0' : '5000'));
  const concurrency = Math.max(1, Number(getArg('--concurrency', isLocal ? '12' : '6')));

  const payer = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(keypairPath, 'utf8'))));
  const conn = new Connection(rpcUrl, {
    commitment: 'confirmed',
    ...(useCurl ? { fetch: makeCurlFetch() } : {}),
  });

  let cachedBh = await conn.getLatestBlockhash('confirmed');
  let bhAt = Date.now();
  let bhPromise = null;
  const getBh = async (force = false) => {
    if (!force && Date.now() - bhAt < 12_000) return cachedBh;
    if (!bhPromise) {
      bhPromise = conn
        .getLatestBlockhash('confirmed')
        .then((r) => {
          cachedBh = r;
          bhAt = Date.now();
          bhPromise = null;
          return r;
        })
        .catch((e) => {
          bhPromise = null;
          throw e;
        });
    }
    return bhPromise;
  };

  const feeIxs = (cu = 50_000) => {
    const arr = [ComputeBudgetProgram.setComputeUnitLimit({ units: cu })];
    if (priorityFee > 0) arr.push(ComputeBudgetProgram.setComputeUnitPrice({ microLamports: priorityFee }));
    return arr;
  };

  if (closeBufferOnly) {
    const bufKp = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(bufferKeypairFile, 'utf8'))));
    const sig = await sendConfirm(
      conn,
      payer,
      [],
      [...feeIxs(30_000), ixClose(bufKp.publicKey, payer.publicKey, payer.publicKey)],
      getBh,
      { isLocal }
    );
    console.log(`Closed buffer ${bufKp.publicKey.toBase58()} -> refunded to ${payer.publicKey.toBase58()} sig=${sig}`);
    return;
  }

  const programKp = upgradeMode
    ? null
    : Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(programKeypairPath, 'utf8'))));
  const programPk = upgradeMode
    ? (fs.existsSync(programKeypairPath)
        ? Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(programKeypairPath, 'utf8')))).publicKey
        : new PublicKey(programKeypairPath))
    : programKp.publicKey;
  const elf = fs.readFileSync(soPath);
  const maxDataLen = elf.length;
  const [programDataPk] = PublicKey.findProgramAddressSync(
    [programPk.toBuffer()],
    BPF_LOADER_UPGRADEABLE_ID
  );

  let bufferKp;
  let reuseBuffer = false;
  if (fs.existsSync(bufferKeypairFile)) {
    bufferKp = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(bufferKeypairFile, 'utf8'))));
    const info = await conn.getAccountInfo(bufferKp.publicKey, 'confirmed');
    if (info && info.data.length === BUFFER_METADATA_SIZE + elf.length) {
      reuseBuffer = true;
      console.log(`Reusing existing buffer ${bufferKp.publicKey.toBase58()}`);
    }
  }
  if (!reuseBuffer) {
    bufferKp = Keypair.generate();
    fs.writeFileSync(bufferKeypairFile, JSON.stringify(Array.from(bufferKp.secretKey)), { mode: 0o600 });
  }

  const startBal = await conn.getBalance(payer.publicKey);
  const bufSpace = BUFFER_METADATA_SIZE + elf.length;
  const bufRent = await conn.getMinimumBalanceForRentExemption(bufSpace);
  const progRent = await conn.getMinimumBalanceForRentExemption(PROGRAM_ACCOUNT_SIZE);

  console.log(upgradeMode ? '=== Pure-HTTP BPF Loader v3 Upgrade ===' : '=== Pure-HTTP BPF Loader v3 Deploy ===');
  console.log('  RPC:           ', rpcUrl, useCurl ? '(curl HTTP)' : '(native HTTP)');
  console.log('  Payer:         ', payer.publicKey.toBase58(), `(${(startBal / LAMPORTS_PER_SOL).toFixed(6)} SOL)`);
  console.log('  Program ID:    ', programPk.toBase58());
  console.log('  ProgramData:   ', programDataPk.toBase58());
  console.log('  Buffer:        ', bufferKp.publicKey.toBase58(), `(saved to ${bufferKeypairFile})`);
  console.log('  ELF bytes:     ', elf.length);
  console.log('  Buffer rent:   ', (bufRent / LAMPORTS_PER_SOL).toFixed(6), 'SOL');
  console.log('  Program rent:  ', (progRent / LAMPORTS_PER_SOL).toFixed(6), 'SOL');

  if (!reuseBuffer) {
    console.log('\n[1/3] Creating & initializing buffer account...');
    const sig1 = await sendConfirm(
      conn,
      payer,
      [bufferKp],
      [
        ...feeIxs(50_000),
        SystemProgram.createAccount({
          fromPubkey: payer.publicKey,
          newAccountPubkey: bufferKp.publicKey,
          lamports: bufRent,
          space: bufSpace,
          programId: BPF_LOADER_UPGRADEABLE_ID,
        }),
        ixInitBuffer(bufferKp.publicKey, payer.publicKey),
      ],
      getBh,
      { isLocal }
    );
    console.log('  Buffer created:', sig1);
  }

  const chunks = [];
  for (let off = 0; off < elf.length; off += CHUNK_SIZE) {
    chunks.push({ off, bytes: elf.subarray(off, Math.min(elf.length, off + CHUNK_SIZE)) });
  }
  console.log(`\n[2/3] Writing ${chunks.length} chunks (${CHUNK_SIZE} B/tx, concurrency=${concurrency})...`);
  let nextIdx = 0;
  let done = 0;
  async function writeWorker() {
    while (true) {
      const i = nextIdx++;
      if (i >= chunks.length) break;
      const { off, bytes } = chunks[i];
      await sendConfirm(
        conn,
        payer,
        [],
        [...feeIxs(30_000), ixWrite(bufferKp.publicKey, payer.publicKey, off, bytes)],
        getBh,
        { isLocal }
      );
      done += 1;
      if (done % 25 === 0 || done === chunks.length) {
        console.log(`  written: ${done}/${chunks.length} chunks (${((done / chunks.length) * 100).toFixed(0)}%)`);
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, chunks.length) }, () => writeWorker()));

  let deploySig;
  if (upgradeMode) {
    const pdInfo = await conn.getAccountInfo(programDataPk, 'confirmed');
    if (!pdInfo) throw new Error(`ProgramData ${programDataPk.toBase58()} not found for upgrade`);
    const curLen = pdInfo.data.length - 45;
    if (elf.length > curLen) {
      const extra = Math.max(10240, elf.length - curLen); // SIMD-0431 minimum extend size = 10,240 B
      console.log(`\n[2.5/3] Extending ProgramData by ${extra} bytes (${curLen} -> ${curLen + extra})...`);
      const extSig = await sendConfirm(
        conn,
        payer,
        [],
        [...feeIxs(50_000), ixExtendProgram(programDataPk, programPk, payer.publicKey, extra)],
        getBh,
        { isLocal }
      );
      console.log('  Extended ProgramData:', extSig);
    }
    console.log('\n[3/3] Executing Upgrade (verifying SBPFv3 ELF & refunding buffer)...');
    deploySig = await sendConfirm(
      conn,
      payer,
      [],
      [...feeIxs(200_000), ixUpgrade(programDataPk, programPk, bufferKp.publicKey, payer.publicKey, payer.publicKey)],
      getBh,
      { isLocal }
    );
    console.log('  UPGRADE TX:', deploySig);
  } else {
    console.log('\n[3/3] Executing DeployWithMaxDataLen (verifying SBPFv3 ELF & closing buffer)...');
    deploySig = await sendConfirm(
      conn,
      payer,
      [programKp],
      [
        ...feeIxs(200_000),
        SystemProgram.createAccount({
          fromPubkey: payer.publicKey,
          newAccountPubkey: programPk,
          lamports: progRent,
          space: PROGRAM_ACCOUNT_SIZE,
          programId: BPF_LOADER_UPGRADEABLE_ID,
        }),
        ixDeployWithMaxDataLen(
          payer.publicKey,
          programDataPk,
          programPk,
          bufferKp.publicKey,
          payer.publicKey,
          maxDataLen
        ),
      ],
      getBh,
      { isLocal }
    );
    console.log('  DEPLOY TX:', deploySig);
  }

  // Confirm whether buffer was drained automatically; close it explicitly if any lamports remain.
  const bufAfter = await conn.getAccountInfo(bufferKp.publicKey, 'confirmed');
  if (bufAfter && bufAfter.lamports > 0) {
    console.log(`  Closing remaining buffer (${(bufAfter.lamports / LAMPORTS_PER_SOL).toFixed(6)} SOL)...`);
    const closeSig = await sendConfirm(
      conn,
      payer,
      [],
      [...feeIxs(30_000), ixClose(bufferKp.publicKey, payer.publicKey, payer.publicKey)],
      getBh,
      { isLocal }
    );
    console.log('  Buffer closed & refunded:', closeSig);
  }

  try {
    fs.unlinkSync(bufferKeypairFile);
  } catch {
    // ignore
  }

  const endBal = await conn.getBalance(payer.publicKey);
  console.log(upgradeMode ? '\n=== PROGRAM UPGRADED ===' : '\n=== PROGRAM DEPLOYED ===');
  console.log('  Program ID:   ', programPk.toBase58());
  console.log('  Deploy Tx:    ', deploySig);
  console.log('  Start Bal:    ', (startBal / LAMPORTS_PER_SOL).toFixed(6), 'SOL');
  console.log('  End Bal:      ', (endBal / LAMPORTS_PER_SOL).toFixed(6), 'SOL');
  console.log('  Net SOL Cost: ', ((startBal - endBal) / LAMPORTS_PER_SOL).toFixed(6), 'SOL');
}

main().catch((e) => {
  console.error('\nDEPLOY ERROR:', e);
  process.exit(1);
});
