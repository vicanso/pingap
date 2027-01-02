import React from "react";
import { Trash2 } from "lucide-react";
import { toast } from "sonner";
import { useShallow } from "zustand/react/shallow";
import { HoldDeleteButton } from "@/components/hold-delete-button";
import {
  notifySiteBatchResultToast,
  type ConflictPromptState,
} from "@/components/sites/site-toast";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  computeSiteDeletePlan,
  type ConfigData,
  type DerivedSite,
  type SiteDeletePlan,
} from "@/helpers/sites";
import { formatError } from "@/helpers/util";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import useBasicState from "@/states/basic";
import useConfigState, {
  isConfigConflictError,
  type BatchDeleteOp,
  type BatchUpsertOp,
  type CertificateInfo,
  type ConfigDiffResult,
} from "@/states/config";

function DeletePlanSection({
  title,
  items,
  tone = "delete",
}: {
  title: string;
  items: string[];
  tone?: "delete" | "update" | "preserved";
}) {
  if (items.length === 0) {
    return null;
  }
  return (
    <div className="space-y-1.5">
      <p className="text-xs font-medium text-muted-foreground">{title}</p>
      <div className="flex flex-wrap gap-1.5">
        {items.map((item) => (
          <Badge
            key={item}
            variant="outline"
            className={cn(
              "machine max-w-full break-all font-normal",
              tone === "delete" && "border-down/35 bg-down/10 text-down",
              tone === "update" && "border-warn/35 bg-warn/10 text-warn",
              tone === "preserved" && "border-ok/35 bg-ok/10 text-ok",
            )}
          >
            {item}
          </Badge>
        ))}
      </div>
    </div>
  );
}

export function DeleteSiteDialogContent({
  site,
  config,
  certificateInfos,
  onClose,
  onDeleted,
  onConflict,
}: {
  site: DerivedSite;
  config: ConfigData;
  certificateInfos: Record<string, CertificateInfo>;
  onClose: () => void;
  onDeleted?: () => void;
  onConflict: (state: ConflictPromptState) => void;
}) {
  const sitesI18n = useI18n("sites");
  const commonI18n = useI18n();
  const [batchUpdate, clearPendingRestart] = useConfigState(
    useShallow((state) => [state.batchUpdate, state.clearPendingRestart]),
  );
  const [basicInfo, restartProcess, fetchBasicInfo] = useBasicState(
    useShallow((state) => [state.data, state.restart, state.fetch]),
  );
  const [deleting, setDeleting] = React.useState(false);

  const plan: SiteDeletePlan = React.useMemo(
    () => computeSiteDeletePlan(config, site, certificateInfos),
    [config, site, certificateInfos],
  );

  const hasDeletions =
    plan.serversToDelete.length > 0 ||
    plan.locationsToDelete.length > 0 ||
    plan.pluginsToDelete.length > 0 ||
    plan.upstreamsToDelete.length > 0 ||
    plan.certificatesToDelete.length > 0;

  const siteLabel = site.isCatchAll
    ? site.id
    : site.domains.join(", ") || site.id;

  const upserts: BatchUpsertOp[] = [];
  for (const srvUpdate of plan.serversToUpdate) {
    const currentSrv = config.servers?.[srvUpdate.name];
    if (!currentSrv) {
      continue;
    }
    const removeSet = new Set(srvUpdate.removedLocations);
    const nextLocations = (currentSrv.locations || []).filter(
      (loc) => !removeSet.has(loc),
    );
    if (nextLocations.length === (currentSrv.locations || []).length) {
      continue;
    }
    upserts.push({
      category: "server",
      name: srvUpdate.name,
      config: {
        ...currentSrv,
        locations: nextLocations,
      },
    });
  }
  const deletes: BatchDeleteOp[] = [
    ...plan.serversToDelete.map((name) => ({ category: "server", name })),
    ...plan.locationsToDelete.map((name) => ({ category: "location", name })),
    ...plan.pluginsToDelete.map((name) => ({ category: "plugin", name })),
    ...plan.upstreamsToDelete.map((name) => ({ category: "upstream", name })),
    ...plan.certificatesToDelete.map((name) => ({
      category: "certificate",
      name,
    })),
  ];

  const runDelete = async (): Promise<ConfigDiffResult | null> => {
    if (upserts.length === 0 && deletes.length === 0) {
      return null;
    }
    return await batchUpdate({
      upserts,
      deletes,
      remark: `delete site ${site.id}`,
    });
  };

  const handleConfirmDelete = async () => {
    if (deleting) {
      return;
    }
    setDeleting(true);
    try {
      const diffResult = await runDelete();
      notifySiteBatchResultToast({
        diffResult,
        successMessage: sitesI18n("deleteSuccess"),
        readOnly: basicInfo.read_only,
        restartUnsupported: basicInfo.restart_unsupported,
        restartProcess,
        fetchBasicInfo,
        clearPendingRestart,
        commonI18n,
      });
      onDeleted?.();
      onClose();
    } catch (err) {
      if (isConfigConflictError(err)) {
        const serverUpdateMatch =
          err.data.category === "server"
            ? plan.serversToUpdate.find((s) => s.name === err.data.name)
            : undefined;
        const currentSrv = serverUpdateMatch
          ? config.servers?.[serverUpdateMatch.name]
          : undefined;
        onConflict({
          conflict: err.data,
          action: serverUpdateMatch ? "save" : "remove",
          failTitle: sitesI18n("deleteFail"),
          pendingPayload:
            serverUpdateMatch && currentSrv
              ? {
                  ...currentSrv,
                  locations: serverUpdateMatch.remainingLocations,
                }
              : undefined,
          retry: async () => {
            const diffResult = await runDelete();
            notifySiteBatchResultToast({
              diffResult,
              successMessage: sitesI18n("deleteSuccess"),
              readOnly: basicInfo.read_only,
              restartUnsupported: basicInfo.restart_unsupported,
              restartProcess,
              fetchBasicInfo,
              clearPendingRestart,
              commonI18n,
            });
            onDeleted?.();
            onClose();
          },
        });
      } else {
        toast.error(sitesI18n("deleteFail"), {
          description: formatError(err),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      <DialogHeader className="shrink-0 border-b border-border bg-surface-subtle px-5 py-4 pr-12 text-left sm:px-6">
        <DialogTitle className="flex items-center gap-2 text-down">
          <Trash2 className="size-4 shrink-0" />
          <span>{sitesI18n("deleteTitle")}</span>
        </DialogTitle>
        <DialogDescription>
          {sitesI18n("deleteDescription", { site: siteLabel })}
        </DialogDescription>
      </DialogHeader>

      <div className="min-h-0 flex-1 space-y-3.5 overflow-y-auto overscroll-contain px-5 py-4 sm:px-6">
        {plan.serversToUpdate.length > 0 && (
          <div className="space-y-1.5">
            <p className="text-xs font-medium text-muted-foreground">
              {sitesI18n("deleteServersUpdateTitle")}
            </p>
            <div className="space-y-1.5">
              {plan.serversToUpdate.map((srv) => (
                <div
                  key={srv.name}
                  className="rounded-md border border-warn/30 bg-warn/[0.06] px-3 py-2 text-xs"
                >
                  <span className="machine font-medium text-foreground">
                    {srv.name}
                  </span>
                  <p className="mt-0.5 text-muted-foreground">
                    {sitesI18n("deleteServersUpdateDetail", {
                      removed: srv.removedLocations.join(", "),
                      kept: srv.remainingLocations.join(", "),
                    })}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}

        {hasDeletions ? (
          <div className="space-y-3 rounded-md border border-border bg-card p-3.5">
            <DeletePlanSection
              title={sitesI18n("deleteServersTitle")}
              items={plan.serversToDelete}
            />
            <DeletePlanSection
              title={sitesI18n("deleteLocationsTitle")}
              items={plan.locationsToDelete}
            />
            <DeletePlanSection
              title={sitesI18n("deletePluginsTitle")}
              items={plan.pluginsToDelete}
            />
            <DeletePlanSection
              title={sitesI18n("deleteUpstreamsTitle")}
              items={plan.upstreamsToDelete}
            />
            <DeletePlanSection
              title={sitesI18n("deleteCertificatesTitle")}
              items={plan.certificatesToDelete}
            />
          </div>
        ) : (
          <p className="rounded-md border border-dashed border-border px-3 py-2.5 text-xs text-muted-foreground">
            {sitesI18n("deleteNothingToDelete")}
          </p>
        )}

        {plan.preserved.length > 0 && (
          <div className="rounded-md border border-ok/25 bg-ok/[0.05] p-3.5">
            <DeletePlanSection
              title={sitesI18n("deletePreservedTitle")}
              items={plan.preserved.map(
                (item) => `${item.category}: ${item.name}`,
              )}
              tone="preserved"
            />
          </div>
        )}
      </div>

      <DialogFooter className="shrink-0 flex-col gap-2 border-t border-border bg-surface-subtle px-5 py-3.5 sm:flex-row sm:items-center sm:justify-between sm:px-6">
        <Button
          type="button"
          variant="outline"
          className="cursor-pointer sm:w-auto"
          onClick={onClose}
          disabled={deleting}
        >
          {commonI18n("cancel")}
        </Button>
        <div className="w-full sm:w-52">
          <HoldDeleteButton
            label={commonI18n("holdToRemove")}
            holdingLabel={commonI18n("holdingToRemove")}
            loading={deleting}
            onConfirm={handleConfirmDelete}
          />
        </div>
      </DialogFooter>
    </div>
  );
}
