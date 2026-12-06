import { M0_ACTIONS } from "@monaca/ui";
import { computed } from "vue";

import { t } from "@/i18n";

/**
 * The audit action codes as sentences, for every surface that lists decisions.
 *
 * Two pages show them (the audit trail and the overview's recent decisions) and they must agree:
 * "创建了账号" in one place and `account.created` in the other reads like a broken translation
 * rather than a missing one. One function, one vocabulary.
 */
export function useActionLabels() {
  return computed(() =>
    Object.fromEntries(
      M0_ACTIONS.map((code) => [code, t(`audit.actions.${code.replace(/\./g, "_")}` as never)]),
    ),
  );
}
