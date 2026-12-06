import { toast } from "@monaca/ui";

import { t } from "@/i18n";

import { chainHeadFingerprint } from "./chain-head";

/**
 * Copy a chain head in the form that can be anchored elsewhere.
 *
 * Two pages show a head (the audit trail and the overview's audit card) and both need the same
 * behaviour, including the part that matters least often: when the clipboard is unavailable — a
 * denied permission, an insecure context, a browser without the API — the fingerprint is shown so
 * it can still be copied by hand. A copy button that silently does nothing is worse than none.
 */
export function useCopyHead() {
  return async (chain: string, seq: number, hash: string): Promise<void> => {
    const fingerprint = chainHeadFingerprint(chain, seq, hash);
    try {
      await navigator.clipboard.writeText(fingerprint);
      toast({
        title: t("audit.headCopied"),
        description: t("audit.headCopiedDescription", { fingerprint }),
      });
    } catch {
      toast({ title: t("audit.headCopyFailed"), description: fingerprint, variant: "error" });
    }
  };
}
