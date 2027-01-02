import {
  ChevronDown,
  ChevronUp,
  Container,
  LoaderCircle,
  RefreshCw,
} from "lucide-react";
import { useI18n } from "@/i18n";
import {
  deriveContainerExposePlan,
  formatDockerPorts,
  isContainerExposed,
  type DockerContainersResponse,
  type LocalDockerContainer,
} from "@/helpers/docker";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import type { QuickSiteScenario } from "@/helpers/quick-site";

export function DockerContainerPicker({
  scenario,
  readOnly,
  open,
  loading,
  dockerResponse,
  dockerError,
  selectedContainerId,
  onToggle,
  onRefresh,
  onSelect,
}: {
  scenario: QuickSiteScenario;
  readOnly: boolean;
  open: boolean;
  loading: boolean;
  dockerResponse: DockerContainersResponse | null;
  dockerError: string;
  selectedContainerId: string | null;
  onToggle: () => void;
  onRefresh: () => void;
  onSelect: (container: LocalDockerContainer) => void;
}) {
  const wizardI18n = useI18n("quickSite");
  const sitesI18n = useI18n("sites");

  return (
    <div className="space-y-2 rounded-md border border-border bg-surface-subtle/50 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <button
          type="button"
          className="flex cursor-pointer items-center gap-1.5 text-xs font-medium text-foreground hover:text-primary"
          onClick={onToggle}
        >
          <Container className="size-3.5 text-primary" />
          <span>{wizardI18n("pickContainerToggle")}</span>
          {open ? (
            <ChevronUp className="size-3.5 text-muted-foreground" />
          ) : (
            <ChevronDown className="size-3.5 text-muted-foreground" />
          )}
        </button>
        {open && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            disabled={loading}
            className="h-6 cursor-pointer gap-1 px-2 text-[11.5px]"
            onClick={onRefresh}
          >
            <RefreshCw className={cn("size-3", loading && "animate-spin")} />
            {wizardI18n("pickContainerRefresh")}
          </Button>
        )}
      </div>

      {open && (
        <div className="space-y-2 pt-1">
          {scenario === "docker" && (
            <p className="text-[11px] leading-relaxed text-muted-foreground">
              {wizardI18n("pickContainerDockerNote")}
            </p>
          )}
          {loading && !dockerResponse ? (
            <div className="flex items-center gap-2 py-2 text-xs text-muted-foreground">
              <LoaderCircle className="size-3.5 animate-spin" />
              <span>{wizardI18n("pickContainerLoading")}</span>
            </div>
          ) : dockerError || (dockerResponse && !dockerResponse.available) ? (
            <div className="space-y-1 rounded border border-warn/40 bg-warn/10 p-2.5 text-xs">
              <p className="font-medium text-foreground">
                {wizardI18n("pickContainerUnavailable")}
              </p>
              {(dockerError || dockerResponse?.error) && (
                <p className="machine break-all text-[11px] text-muted-foreground">
                  {dockerError || dockerResponse?.error}
                </p>
              )}
              <p className="text-[11px] text-muted-foreground">
                {wizardI18n("pickContainerSocketHint")}
              </p>
            </div>
          ) : !dockerResponse || dockerResponse.containers.length === 0 ? (
            <p className="py-1 text-xs text-muted-foreground">
              {wizardI18n("pickContainerEmpty")}
            </p>
          ) : (
            <div className="max-h-56 space-y-1.5 overflow-y-auto overscroll-contain pr-0.5">
              {dockerResponse.containers.map((container) => {
                const plan = deriveContainerExposePlan(container);
                const canApply =
                  scenario === "docker"
                    ? Boolean(plan.dockerLabelSelector || plan.upstream)
                    : plan.canExpose;
                const displayTarget =
                  scenario === "docker" && plan.dockerLabelSelector
                    ? plan.dockerLabelSelector
                    : plan.upstream;
                const portsText = formatDockerPorts(container.ports).join(", ");
                const exposed = isContainerExposed(container);
                const selected = selectedContainerId === container.id;

                return (
                  <button
                    key={container.id}
                    type="button"
                    disabled={readOnly || !canApply}
                    onClick={() => onSelect(container)}
                    className={cn(
                      "flex w-full cursor-pointer flex-col gap-1 rounded border px-2.5 py-2 text-left text-xs transition-colors disabled:cursor-not-allowed disabled:opacity-55",
                      selected
                        ? "border-primary bg-primary/8"
                        : "border-border bg-card hover:border-primary/50 hover:bg-accent/40",
                    )}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-1.5">
                        <span className="machine truncate font-medium text-foreground">
                          {container.name}
                        </span>
                        {exposed && (
                          <Badge
                            variant="outline"
                            className="border-ok/30 bg-ok/10 text-[10.5px] font-normal text-ok"
                          >
                            {sitesI18n("dockerAlreadyExposed")}
                          </Badge>
                        )}
                        {selected && (
                          <Badge className="text-[10.5px]">
                            {wizardI18n("pickContainerSelected")}
                          </Badge>
                        )}
                      </div>
                      <span className="machine shrink-0 text-[11px] font-medium text-primary">
                        {displayTarget ||
                          wizardI18n("pickContainerNoEndpoint")}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-muted-foreground">
                      <span className="machine truncate">{container.image}</span>
                      <span>{container.status || container.state}</span>
                      {portsText && (
                        <span className="machine truncate">{portsText}</span>
                      )}
                      {exposed && (
                        <span className="machine truncate text-ok">
                          {wizardI18n("pickContainerMatchedHint", {
                            upstreams: container.matched_upstreams.join(", "),
                          })}
                        </span>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
