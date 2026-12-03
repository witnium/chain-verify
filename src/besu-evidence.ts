/**
 * Transactions and receipts proven against authenticated Besu headers.
 *
 * A transaction is accepted only when its canonical encoding is the value
 * stored at rlp(txIndex) under the header's transactionsRoot, and its
 * receipt is the value at the same key under receiptsRoot. Using the one
 * index for both proofs binds the receipt to that transaction.
 */

import { RlpStructuredData, Transaction, decodeRlp, getBytes, getCreateAddress, keccak256 } from 'ethers';
import { MptProofError, indexKey, verifyMptProof } from './mpt';
import type { BesuHeader, EvidenceTransaction } from './pack-types';

export class EvidenceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EvidenceError';
  }
}

export interface ReceiptLog {
  address: string;
  topics: string[];
  data: string;
  /** Index of the log within its receipt. */
  index: number;
}

export interface ProvenTransaction {
  blockNumber: number;
  txIndex: number;
  hash: string;
  from: string;
  to: string | null;
  nonce: number;
  data: string;
  succeeded: boolean;
  logs: ReceiptLog[];
  /** Set for contract creations: the address CREATE assigned. */
  createdAddress: string | null;
}

function decodeTransaction(raw: string, where: string): Transaction {
  let tx: Transaction;
  try {
    tx = Transaction.from(raw);
  } catch (e) {
    throw new EvidenceError(`${where}: transaction does not decode: ${(e as Error).message}`);
  }
  if (tx.serialized.toLowerCase() !== raw.toLowerCase()) {
    throw new EvidenceError(`${where}: transaction encoding is not canonical`);
  }
  if (!tx.from) throw new EvidenceError(`${where}: transaction is unsigned`);
  return tx;
}

function asList(value: RlpStructuredData, what: string): RlpStructuredData[] {
  if (!Array.isArray(value)) throw new EvidenceError(`${what} is not a list`);
  return value;
}

function asBytes(value: RlpStructuredData, what: string): string {
  if (typeof value !== 'string') throw new EvidenceError(`${what} is a list`);
  return value.toLowerCase();
}

/** Decode an EIP-2718 receipt: legacy RLP, or type byte ‖ RLP. */
export function decodeReceipt(
  raw: string,
  expectedType: number,
  where: string,
): { succeeded: boolean; logs: ReceiptLog[] } {
  const bytes = getBytes(raw);
  if (bytes.length === 0) throw new EvidenceError(`${where}: empty receipt`);
  let body: Uint8Array;
  let type: number;
  if (bytes[0] >= 0xc0) {
    type = 0;
    body = bytes;
  } else if (bytes[0] <= 0x7f) {
    type = bytes[0];
    body = bytes.slice(1);
  } else {
    throw new EvidenceError(`${where}: receipt has an invalid leading byte`);
  }
  if (type !== expectedType) {
    throw new EvidenceError(`${where}: receipt type ${type} differs from transaction type ${expectedType}`);
  }
  let decoded: RlpStructuredData;
  try {
    decoded = decodeRlp(body);
  } catch (e) {
    throw new EvidenceError(`${where}: receipt is not RLP: ${(e as Error).message}`);
  }
  const fields = asList(decoded, `${where}: receipt`);
  if (fields.length !== 4) throw new EvidenceError(`${where}: receipt has ${fields.length} fields`);
  const status = asBytes(fields[0], `${where}: receipt status`);
  if (status !== '0x' && status !== '0x01') {
    throw new EvidenceError(`${where}: receipt carries a state root instead of a status`);
  }
  const logs = asList(fields[3], `${where}: receipt logs`).map((log, i) => {
    const parts = asList(log, `${where}: log ${i}`);
    if (parts.length !== 3) throw new EvidenceError(`${where}: log ${i} has ${parts.length} fields`);
    const address = asBytes(parts[0], `${where}: log ${i} address`);
    if (getBytes(address).length !== 20) throw new EvidenceError(`${where}: log ${i} address is not 20 bytes`);
    const topics = asList(parts[1], `${where}: log ${i} topics`).map((t, j) => {
      const topic = asBytes(t, `${where}: log ${i} topic ${j}`);
      if (getBytes(topic).length !== 32) throw new EvidenceError(`${where}: log ${i} topic ${j} is not 32 bytes`);
      return topic;
    });
    return { address, topics, data: asBytes(parts[2], `${where}: log ${i} data`), index: i };
  });
  return { succeeded: status === '0x01', logs };
}

/** Prove one evidence transaction and its receipt against its block header. */
export function proveTransaction(header: BesuHeader, ev: EvidenceTransaction): ProvenTransaction {
  const where = `transaction ${ev.blockNumber}/${ev.txIndex}`;
  const key = indexKey(ev.txIndex);
  try {
    const tx = verifyMptProof(header.transactionsRoot, key, ev.transactionProof);
    if (tx !== ev.transaction.toLowerCase()) {
      throw new EvidenceError(`${where}: the transaction proof proves a different transaction`);
    }
    const receipt = verifyMptProof(header.receiptsRoot, key, ev.receiptProof);
    if (receipt !== ev.receipt.toLowerCase()) {
      throw new EvidenceError(`${where}: the receipt proof proves a different receipt`);
    }
  } catch (e) {
    if (e instanceof MptProofError) throw new EvidenceError(`${where}: ${e.message}`);
    throw e;
  }
  const tx = decodeTransaction(ev.transaction, where);
  const receipt = decodeReceipt(ev.receipt, tx.type ?? 0, where);
  const from = tx.from!.toLowerCase();
  const to = tx.to ? tx.to.toLowerCase() : null;
  return {
    blockNumber: ev.blockNumber,
    txIndex: ev.txIndex,
    hash: keccak256(ev.transaction),
    from,
    to,
    nonce: tx.nonce,
    data: tx.data.toLowerCase(),
    succeeded: receipt.succeeded,
    logs: receipt.logs,
    createdAddress: to === null ? getCreateAddress({ from, nonce: tx.nonce }).toLowerCase() : null,
  };
}
