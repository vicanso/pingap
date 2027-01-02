import {
  AlertTriangle,
  ArrowRight,
  Container,
  LoaderCircle,
  RefreshCw,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  deriveContainerExposePlan,
  formatDockerPorts,
  isContainerExposed,
  type ContainerExposePlan,
  type DockerContainersResponse,
} from "@/helpers/docker";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

export function DockerDiscoveryDialog({
  open,
  readOnly,
  dockerLoading,
  dockerResponse,
  dockerError,
  onOpenChange,
  onRefresh,
  onExpose,
}: {
  open: boolean;
  readOnly: boolean;
  dockerLoading: boolean;
  dockerResponse: DockerContainersResponse | null;
  dockerError: string;
  onOpenChange: (open: boolean) => void;
  onRefresh: () => void;
  onExpose: (plan: ContainerExposePlan) => void;
}) {
  const sitesI18n = useI18n("sites");

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[90dvh] flex-col gap-0 overflow-hidden p-0 sm:max-w-2xl">
        <DialogHeader className="shrink-0 border-b border-border bg-surface-subtle px-5 py-4 pr-12 text-left sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <DialogTitle className="flex items-center gap-2">
                <Container className="size-4 text-primary" />
                <span>{sitesI18n("dockerDialogTitle")}</span>
              </DialogTitle>
              <DialogDescription className="mt-1">
                {sitesI18n("dockerDialogDesc")}
              </DialogDescription>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={dockerLoading}
              className="cursor-pointer gap-1.5"
              onClick={onRefresh}
            >
              <RefreshCw
                className={cn("size-3.5", dockerLoading && "animate-spin")}
              />
              {sitesI18n("dockerRefresh")}
            </Button>
          </div>
        </DialogHeader>

        <div className="min-h-0 flex-1 space-y-3 overflow-y-auto overscroll-contain px-5 py-4 sm:px-6">
          {dockerLoading && !dockerResponse ? (
            <div className="flex items-center gap-2 py-8 text-sm text-muted-foreground">
              <LoaderCircle className="size-4 animate-spin" />
              <span>{sitesI18n("dockerLoading")}</span>
            </div>
          ) : dockerError || (dockerResponse && !dockerResponse.available) ? (
            <div className="space-y-2 rounded-lg border border-warn/40 bg-warn/10 p-4 text-xs">
              <div className="flex items-center gap-2 font-semibold text-foreground">
                <AlertTriangle className="size-4 shrink-0 text-warn" />
                <span>{sitesI18n("dockerUnavailableTitle")}</span>
              </div>
              <p className="leading-relaxed text-muted-foreground">
                {sitesI18n("dockerUnavailableHint")}
              </p>
              {(dockerError || dockerResponse?.error) && (
                <div className="machine rounded border border-border bg-card px-2.5 py-2 text-[11.5px] break-all text-down">
                  {dockerError || dockerResponse?.error}
                </div>
              )}
            </div>
          ) : !dockerResponse || dockerResponse.containers.length === 0 ? (
            <div className="rounded-lg border border-dashed border-border px-4 py-8 text-center text-sm text-muted-foreground">
              {sitesI18n("dockerEmpty")}
            </div>
          ) : (
            <div className="space-y-3">
              {dockerResponse.containers.map((container) => {
                const plan = deriveContainerExposePlan(container);
                const portsList = formatDockerPorts(container.ports);
                const exposed = isContainerExposed(container);
                const exposeDisabled = readOnly || !plan.canExpose;
                const disabledTitle = readOnly
                  ? sitesI18n("dockerExposeDisabledReadOnly")
                  : !plan.canExpose
                    ? sitesI18n("dockerExposeDisabledNoEndpoint")
                    : undefined;

                return (
                  <div
                    key={container.id}
                    className="space-y-2.5 rounded-lg border border-border bg-card p-3.5"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="machine text-sm font-semibold text-foreground">
                            {container.name}
                          </span>
                          <span className="machine rounded border border-border bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">
                            {container.id}
                          </span>
                          {exposed && (
                            <Badge
                              variant="outline"
                              className="border-ok/30 bg-ok/10 text-[11px] font-medium text-ok"
                            >
                              {sitesI18n("dockerAlreadyExposed")}
                            </Badge>
                          )}
                        </div>
                        {exposed && (
                          <p className="machine text-[11.5px] text-ok">
                            {sitesI18n("dockerMatchedUpstreams", {
                              names: container.matched_upstreams.join(", "),
                            })}
                          </p>
                        )}
                      </div>

                      <Button
                        type="button"
                        size="sm"
                        disabled={exposeDisabled}
                        title={disabledTitle}
                        className="cursor-pointer gap-1.5"
                        onClick={() => onExpose(plan)}
                      >
                        <ArrowRight className="size-3.5" />
                        {sitesI18n("dockerExposeAction")}
                      </Button>
                    </div>

                    <div className="grid grid-cols-1 gap-2 rounded-md border border-border bg-surface-subtle/50 p-2.5 text-xs sm:grid-cols-2">
                      <div className="min-w-0">
                        <span className="text-muted-foreground">
                          {sitesI18n("dockerImageLabel")}:{" "}
                        </span>
                        <span
                          title={container.image}
                          className="machine break-all font-medium text-foreground"
                        >
                          {container.image}
                        </span>
                      </div>
                      <div className="min-w-0">
                        <span className="text-muted-foreground">
                          {sitesI18n("dockerStatusLabel")}:{" "}
                        </span>
                        <span className="font-medium text-foreground">
                          {container.status || container.state}
                        </span>
                      </div>
                      <div className="min-w-0">
                        <span className="text-muted-foreground">
                          {sitesI18n("dockerPortsLabel")}:{" "}
                        </span>
                        <span className="machine break-all text-foreground">
                          {portsList.length > 0
                            ? portsList.join(", ")
                            : sitesI18n("dockerNoPorts")}
                        </span>
                      </div>
                      <div className="min-w-0">
                        <span className="text-muted-foreground">
                          {sitesI18n("dockerSuggestedUpstreamLabel")}:{" "}
                        </span>
                        <span
                          className={cn(
                            "machine break-all font-medium",
                            plan.upstream
                              ? "text-primary"
                              : "text-muted-foreground",
                          )}
                        >
                          {plan.upstream ||
                            sitesI18n("dockerNoSuggestedUpstream")}
                        </span>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <DialogFooter className="shrink-0 border-t border-border bg-surface-subtle px-5 py-3 sm:px-6">
          <Button
            type="button"
            variant="outline"
            onClick={() => onOpenChange(false)}
          >
            {sitesI18n("dockerClose")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
