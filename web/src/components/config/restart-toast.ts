import { toast } from "sonner";
import type { TFunction } from "i18next";
import { formatError } from "@/helpers/util";

export function downloadTextFile(
  filename: string,
  content: string,
  mimeType = "text/plain;charset=utf-8",
) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

export function showConfigRestartWarningToast({
  t,
  items,
  readOnly,
  restartUnsupported,
  restartProcess,
  fetchBasicInfo,
  clearPendingRestart,
  toastId,
}: {
  t: TFunction;
  items: string[];
  readOnly: boolean;
  restartUnsupported: string;
  restartProcess: () => Promise<void>;
  fetchBasicInfo: () => Promise<unknown>;
  clearPendingRestart: () => void;
  toastId?: string | number;
}) {
  const itemsList = items.slice(0, 2).join(", ");
  toast.warning(t("saveRestartRequiredTitle"), {
    ...(toastId !== undefined ? { id: toastId } : {}),
    description: itemsList
      ? t("saveRestartRequiredDescription", { items: itemsList })
      : t("diffDialog.restartRequiredDesc"),
    action:
      !readOnly && !restartUnsupported
        ? {
            label: t("restart"),
            onClick: () => {
              const restartToastId = toast.loading(t("restartPending"));
              restartProcess()
                .then(async () => {
                  clearPendingRestart();
                  await fetchBasicInfo().catch(() => undefined);
                  toast.success(t("restartSuccess"), { id: restartToastId });
                })
                .catch((err) =>
                  toast.error(t("restartFail"), {
                    id: restartToastId,
                    description: formatError(err),
                  }),
                );
            },
          }
        : undefined,
  });
}
