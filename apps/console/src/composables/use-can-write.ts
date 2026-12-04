import { computed } from "vue";

import { useSession } from "@/queries";

/// Whether the signed-in operator may write, from the management tier `/v1/me` reports.
///
/// The tier is `none | read | write | full`; only the last two may change anything. The server is
/// the real gate — every mutation answers 403 for a read-only caller — so this only decides whether
/// the control is offered at all. One composable instead of the same five lines on every page.
export function useCanWrite() {
  const session = useSession();
  return computed(() => {
    const tier = session.data.value?.management ?? "none";
    return tier === "write" || tier === "full";
  });
}
