import { toast } from "sonner";
import { formatError } from "@/helpers/util";
import {
  hasDiffRestartRequired,
  type ConfigConflictDetail,
  type ConfigDiffResult,
} from "@/states/config";

export interface ConflictPromptState {
  conflict: ConfigConflictDetail;
  action: "save" | "remove";
  failTitle?: string;
  pendingPayload?: Record<string, unknown>;
  retry: () => Promise<void>;
}

export function notifySiteBatchResultToast({
  diffResult,
  successMessage,
  readOnly,
  restartUnsupported,
  restartProcess,
  fetchBasicInfo,
  clearPendingRestart,
  commonI18n,
}: {
  diffResult?: ConfigDiffResult | null;
  successMessage: string;
  readOnly: boolean;
  restartUnsupported: string;
  restartProcess: () => Promise<void>;
  fetchBasicInfo: () => Promise<unknown>;
  clearPendingRestart: () => void;
  commonI18n: (key: string, params?: Record<string, string>) => string;
}) {
  if (!hasDiffRestartRequired(diffResult)) {
    toast.success(successMessage);
    return;
  }
  const itemsList = (diffResult?.left_for_restart || []).slice(0, 2).join(", ");
  toast.warning(commonI18n("saveRestartRequiredTitle"), {
    description: itemsList
      ? commonI18n("saveRestartRequiredDescription", { items: itemsList })
      : commonI18n("diffDialog.restartRequiredDesc"),
    action:
      !readOnly && !restartUnsupported
        ? {
            label: commonI18n("restart"),
            onClick: () => {
              const toastId = toast.loading(commonI18n("restartPending"));
              restartProcess()
                .then(async () => {
                  clearPendingRestart();
                  await fetchBasicInfo().catch(() => undefined);
                  toast.success(commonI18n("restartSuccess"), { id: toastId });
                })
                .catch((err) =>
                  toast.error(commonI18n("restartFail"), {
                    id: toastId,
                    description: formatError(err),
                  }),
                );
            },
          }
        : undefined,
  });
}
