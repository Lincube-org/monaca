/**
 * A chain head, in the form somebody can paste into a ticket.
 *
 * Re-verifying a file proves it is internally consistent; it cannot prove that nothing was left
 * out before the export was written. The only defence against omission is an anchor that lives
 * somewhere else — a ticket, a change log, a third-party timestamp. That takes a short, unambiguous
 * string, which is what this formats: chain, position, and the leading bytes of the head digest.
 *
 * Sixteen hex characters is 64 bits: long enough that two different heads will not collide by
 * accident, short enough to read out loud over the phone.
 */
export function chainHeadFingerprint(chain: string, seq: number, hash: string): string {
  if (!/^[0-9a-f]{64}$/.test(hash)) {
    // A fingerprint over something that is not a digest would anchor nothing.
    throw new Error("chainHeadFingerprint needs a 64-character lowercase hex digest");
  }
  return `${chain}#${seq}:${hash.slice(0, 16)}`;
}
