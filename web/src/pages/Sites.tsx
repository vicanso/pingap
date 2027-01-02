import React from "react";
import { Link, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { useShallow } from "zustand/react/shallow";
import {
  AlertTriangle,
  Container,
  FileUp,
  Search,
  Server as ServerIcon,
  X,
} from "lucide-react";
import { ConfigConflictDialog } from "@/components/config-conflict-dialog";
import { LoadingPage } from "@/components/loading";
import { PageShell } from "@/components/page-shell";
import { PluginPresetDialog } from "@/components/plugin-preset-dialog";
import { QuickSiteWizard } from "@/components/quick-site-wizard";
import { DeleteSiteDialogContent } from "@/components/sites/delete-site-dialog";
import { DockerDiscoveryDialog } from "@/components/sites/docker-discovery-dialog";
import { EditSiteDialogContent } from "@/components/sites/edit-site-panel";
import { SiteCard } from "@/components/sites/site-card";
import type { ConflictPromptState } from "@/components/sites/site-toast";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import type {
  ContainerExposePlan,
  DockerContainersResponse,
} from "@/helpers/docker";
import {
  resolveNextFocusedSiteName,
  siteMatchesKeyword,
  siteNeedsAttention,
  type SiteEditDraft,
} from "@/helpers/locations-upstreams";
import request from "@/helpers/request";
import {
  deriveSitesFromConfig,
  getUnmountedLocationNames,
} from "@/helpers/sites";
import { formatError } from "@/helpers/util";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { CONFIG, LOCATIONS, SERVERS } from "@/routers";
import useBasicState from "@/states/basic";
import useConfigState from "@/states/config";

type SiteFilterMode = "all" | "tls" | "attention" | "catchAll";

function subscribeXlDesktop(onStoreChange: () => void) {
  const mql = window.matchMedia("(min-width: 1280px)");
  mql.addEventListener("change", onStoreChange);
  return () => mql.removeEventListener("change", onStoreChange);
}

function useIsXlDesktop(): boolean {
  return React.useSyncExternalStore(
    subscribeXlDesktop,
    () => window.matchMedia("(min-width: 1280px)").matches,
    () => false,
  );
}

export default function Sites() {
  const sitesI18n = useI18n("sites");
  const commonI18n = useI18n();
  const isXlDesktop = useIsXlDesktop();
  const [searchParams, setSearchParams] = useSearchParams();
  const [
    config,
    initialized,
    certificateInfos,
    getCertificateInfos,
    reloadLatest,
    runForceWrite,
    version,
  ] = useConfigState(
    useShallow((state) => [
      state.data,
      state.initialized,
      state.certificateInfos,
      state.getCertificateInfos,
      state.reloadLatest,
      state.runForceWrite,
      state.version,
    ]),
  );
  const [basicInfo, basicInitialized] = useBasicState(
    useShallow((state) => [state.data, state.initialized]),
  );

  React.useEffect(() => {
    if (!initialized) {
      return;
    }
    getCertificateInfos().catch(() => undefined);
  }, [initialized, getCertificateInfos, version]);

  const [filterText, setFilterText] = React.useState("");
  const [filterMode, setFilterMode] = React.useState<SiteFilterMode>("all");
  const [editingSiteId, setEditingSiteId] = React.useState<string | null>(null);
  const [editSeq, setEditSeq] = React.useState(0);
  const [editDraft, setEditDraft] = React.useState<SiteEditDraft | null>(null);
  const editDirtyRef = React.useRef(false);
  const pendingDiscardActionRef = React.useRef<(() => void) | null>(null);
  const [discardEditOpen, setDiscardEditOpen] = React.useState(false);

  const promptDiscardEdit = React.useCallback((action: () => void) => {
    if (editDirtyRef.current) {
      pendingDiscardActionRef.current = action;
      setDiscardEditOpen(true);
    } else {
      action();
    }
  }, []);

  const [presetTargetSiteId, setPresetTargetSiteId] = React.useState<
    string | null
  >(null);
  const [deletingSiteId, setDeletingSiteId] = React.useState<string | null>(
    null,
  );
  const [conflictState, setConflictState] =
    React.useState<ConflictPromptState | null>(null);
  const [conflictBusy, setConflictBusy] = React.useState(false);

  const [dockerDialogOpen, setDockerDialogOpen] = React.useState(false);
  const [dockerLoading, setDockerLoading] = React.useState(false);
  const [dockerResponse, setDockerResponse] =
    React.useState<DockerContainersResponse | null>(null);
  const [dockerError, setDockerError] = React.useState("");
  const [exposeWizardOpen, setExposeWizardOpen] = React.useState(false);
  const [exposePlan, setExposePlan] =
    React.useState<ContainerExposePlan | null>(null);

  const fetchDockerContainers = async () => {
    if (dockerLoading) {
      return;
    }
    setDockerLoading(true);
    setDockerError("");
    try {
      const { data } =
        await request.get<DockerContainersResponse>("/docker/containers");
      setDockerResponse(data);
    } catch (err) {
      setDockerError(formatError(err));
    } finally {
      setDockerLoading(false);
    }
  };

  const handleOpenDockerDialog = () => {
    setDockerDialogOpen(true);
    void fetchDockerContainers();
  };

  const sites = React.useMemo(
    () =>
      deriveSitesFromConfig(
        config,
        certificateInfos,
        basicInfo.upstream_healthy_status,
      ),
    [config, certificateInfos, basicInfo.upstream_healthy_status],
  );

  const unmountedLocations = React.useMemo(
    () => getUnmountedLocationNames(config),
    [config],
  );
  const unmountedServers = React.useMemo(
    () =>
      Object.entries(config.servers || {})
        .filter(([, srv]) => (srv?.locations || []).length === 0)
        .map(([name]) => name)
        .sort(),
    [config.servers],
  );
  const unmountedServersPreview =
    unmountedServers.length > 3
      ? `${unmountedServers.slice(0, 3).join(", ")} +${unmountedServers.length - 3}`
      : unmountedServers.join(", ");

  const focusedName = searchParams.get("name")?.trim() || "";

  const filteredSites = React.useMemo(() => {
    const keyword = filterText.trim().toLowerCase();
    const focusedLower = focusedName.toLowerCase();
    return sites.filter((site) => {
      if (focusedName) {
        const matchesFocus =
          site.id === focusedName ||
          site.id.toLowerCase() === focusedLower ||
          site.domains.some((d) => d.toLowerCase() === focusedLower);
        if (!matchesFocus) {
          return false;
        }
      }
      if (filterMode === "tls") {
        if (!site.servers.some((s) => s.tls) && !site.certificate) {
          return false;
        }
      } else if (filterMode === "attention") {
        if (!siteNeedsAttention(site)) {
          return false;
        }
      } else if (filterMode === "catchAll") {
        if (!site.isCatchAll) {
          return false;
        }
      }
      return siteMatchesKeyword(site, keyword, config);
    });
  }, [sites, focusedName, filterMode, filterText, config]);

  if (!initialized || !basicInitialized) {
    return <LoadingPage />;
  }

  const editingSite = editingSiteId
    ? sites.find((s) => s.id === editingSiteId) || null
    : null;
  const presetTargetSite = presetTargetSiteId
    ? sites.find((s) => s.id === presetTargetSiteId) || null
    : null;
  const deletingSite = deletingSiteId
    ? sites.find((s) => s.id === deletingSiteId) || null
    : null;

  const tlsCount = sites.filter(
    (s) => s.servers.some((srv) => srv.tls) || Boolean(s.certificate),
  ).length;
  const attentionCount = sites.filter((s) => siteNeedsAttention(s)).length;
  const catchAllCount = sites.filter((s) => s.isCatchAll).length;

  const clearFocusedName = () => {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.delete("name");
        return next;
      },
      { replace: true },
    );
  };

  const handleSavedClose = (savedDomains?: string[]) => {
    editDirtyRef.current = false;
    setEditDraft(null);
    setDiscardEditOpen(false);
    setEditingSiteId(null);
    const resolution = resolveNextFocusedSiteName(
      focusedName,
      savedDomains,
      editingSite,
    );
    if (resolution.action === "clear") {
      clearFocusedName();
    } else if (resolution.action === "set" && resolution.nextName) {
      const nextName = resolution.nextName;
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          next.set("name", nextName);
          return next;
        },
        { replace: true },
      );
    }
  };

  const sitesListContent =
    sites.length === 0 ? (
      <div className="flex flex-col items-start gap-3 rounded-lg border border-dashed border-border bg-card px-5 py-7">
        <div className="space-y-1">
          <h2 className="text-sm font-semibold text-foreground">
            {sitesI18n("emptyTitle")}
          </h2>
          <p className="max-w-xl text-xs leading-relaxed text-muted-foreground">
            {sitesI18n("emptyDescription")}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 pt-1">
          {!basicInfo.read_only && (
            <>
              <QuickSiteWizard size="sm" />
              <Button variant="outline" size="sm" asChild>
                <Link to={`${CONFIG}?tab=import&format=nginx`}>
                  <FileUp className="size-3.5" />
                  {sitesI18n("importCta")}
                </Link>
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="cursor-pointer gap-1.5"
                onClick={handleOpenDockerDialog}
              >
                <Container className="size-3.5" />
                {sitesI18n("discoverDockerBtn")}
              </Button>
            </>
          )}
        </div>
      </div>
    ) : (
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="relative w-full max-w-md">
            <Input
              type="text"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              enterKeyHint="search"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              placeholder={sitesI18n("filterPlaceholder")}
              className="h-9 pl-8 pr-8"
            />
            <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground opacity-70" />
            {filterText && (
              <button
                type="button"
                onClick={() => setFilterText("")}
                aria-label={commonI18n("clearSearch")}
                className="absolute right-2 top-1/2 -translate-y-1/2 cursor-pointer rounded-sm p-0.5 text-muted-foreground hover:text-foreground"
              >
                <X className="size-3.5" />
              </button>
            )}
          </div>

          <div
            role="group"
            aria-label={sitesI18n("filterGroupLabel")}
            className="inline-flex flex-wrap items-center gap-1 rounded-lg border border-border bg-muted/75 p-1 dark:bg-input-surface"
          >
            {(
              [
                ["all", sitesI18n("filterAll"), sites.length],
                ["tls", sitesI18n("filterTls"), tlsCount],
                ["attention", sitesI18n("filterAttention"), attentionCount],
                ["catchAll", sitesI18n("filterCatchAll"), catchAllCount],
              ] as const
            ).map(([key, label, count]) => {
              const active = filterMode === key;
              return (
                <button
                  key={key}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setFilterMode(key)}
                  className={cn(
                    "inline-flex cursor-pointer items-center gap-1.5 rounded-[calc(var(--radius-md)-2px)] border px-2.5 py-1 text-xs transition-colors",
                    active
                      ? "border-border/80 bg-card font-medium text-foreground shadow-2xs dark:border-border dark:bg-surface-subtle"
                      : "border-transparent text-muted-foreground hover:text-foreground",
                  )}
                >
                  <span>{label}</span>
                  <span className="figure text-[11px] opacity-80">{count}</span>
                </button>
              );
            })}
          </div>
        </div>

        {focusedName && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-signal/40 bg-signal/5 px-3 py-2 text-xs">
            <span className="machine font-medium text-foreground">
              {sitesI18n("focusedFilter", { name: focusedName })}
            </span>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 cursor-pointer text-xs"
              onClick={clearFocusedName}
            >
              {sitesI18n("clearFilter")}
            </Button>
          </div>
        )}

        {filteredSites.length === 0 ? (
          <div className="rounded-lg border border-dashed border-border bg-card px-6 py-10 text-center text-sm text-muted-foreground">
            {sitesI18n("filterEmpty")}
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4">
            {filteredSites.map((site) => (
              <SiteCard
                key={site.id}
                site={site}
                config={config}
                readOnly={basicInfo.read_only}
                isEditing={editingSite?.id === site.id}
                compactGrid={Boolean(isXlDesktop && editingSite)}
                onEdit={(target) => {
                  if (target.id === editingSiteId) {
                    return;
                  }
                  promptDiscardEdit(() => {
                    editDirtyRef.current = false;
                    setEditDraft(null);
                    setEditingSiteId(target.id);
                    setEditSeq((n) => n + 1);
                  });
                }}
                onPresets={(target) => {
                  promptDiscardEdit(() => {
                    editDirtyRef.current = false;
                    setEditDraft(null);
                    setEditSeq((n) => n + 1);
                    setPresetTargetSiteId(target.id);
                  });
                }}
                onDelete={(target) => {
                  promptDiscardEdit(() => {
                    editDirtyRef.current = false;
                    setEditDraft(null);
                    setEditSeq((n) => n + 1);
                    setDeletingSiteId(target.id);
                  });
                }}
              />
            ))}
          </div>
        )}
      </div>
    );

  const requestCloseEdit = () => {
    promptDiscardEdit(() => {
      editDirtyRef.current = false;
      setEditDraft(null);
      setEditingSiteId(null);
    });
  };

  const editDraftKey = editingSite ? `${editingSite.id}-${editSeq}` : "";

  return (
    <PageShell
      title={sitesI18n("title")}
      description={sitesI18n("summary", { count: sites.length })}
      actions={
        !basicInfo.read_only ? (
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="cursor-pointer gap-1.5"
              onClick={handleOpenDockerDialog}
            >
              <Container className="size-3.5" />
              {sitesI18n("discoverDockerBtn")}
            </Button>
            {sites.length > 0 && (
              <>
                <Button variant="outline" size="sm" asChild>
                  <Link to={`${CONFIG}?tab=import&format=nginx`}>
                    <FileUp className="size-3.5" />
                    {sitesI18n("importCta")}
                  </Link>
                </Button>
                <QuickSiteWizard size="sm" />
              </>
            )}
          </div>
        ) : undefined
      }
    >
      {unmountedLocations.length > 0 && (
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2.5 rounded-lg border border-warn/35 bg-warn/[0.08] px-3.5 py-2.5 text-xs text-foreground">
          <div className="flex min-w-0 items-center gap-2">
            <AlertTriangle className="size-4 shrink-0 text-warn" />
            <span>
              {sitesI18n("unmountedHint", { count: unmountedLocations.length })}
            </span>
          </div>
          <Button variant="outline" size="sm" className="h-7 text-xs" asChild>
            <Link to={LOCATIONS}>{sitesI18n("manageLocations")}</Link>
          </Button>
        </div>
      )}

      {unmountedServers.length > 0 && (
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2.5 rounded-lg border border-border bg-surface-subtle/60 px-3.5 py-2.5 text-xs text-foreground">
          <div className="flex min-w-0 items-center gap-2">
            <ServerIcon className="size-4 shrink-0 text-muted-foreground" />
            <span
              className="min-w-0 break-words"
              title={unmountedServers.join(", ")}
            >
              {sitesI18n("unmountedServersHint", {
                count: unmountedServers.length,
                servers: unmountedServersPreview,
              })}
            </span>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <Button variant="outline" size="sm" className="h-7 text-xs" asChild>
              <Link to={LOCATIONS}>{sitesI18n("manageLocations")}</Link>
            </Button>
            <Button variant="outline" size="sm" className="h-7 text-xs" asChild>
              <Link
                to={
                  unmountedServers.length === 1
                    ? `${SERVERS}?name=${encodeURIComponent(unmountedServers[0])}`
                    : SERVERS
                }
              >
                {sitesI18n("manageServers")}
              </Link>
            </Button>
          </div>
        </div>
      )}

      {isXlDesktop && editingSite ? (
        <div className="flex items-start gap-4">
          <div className="min-w-0 flex-1">{sitesListContent}</div>
          <aside className="sticky top-0 flex max-h-[calc(100dvh-9rem)] w-[420px] shrink-0 flex-col overflow-hidden rounded-xl border border-border bg-card">
            <EditSiteDialogContent
              key={editDraftKey}
              site={editingSite}
              draftKey={editDraftKey}
              draft={editDraft}
              onDraftChange={setEditDraft}
              config={config}
              certificateInfos={certificateInfos}
              dirtyRef={editDirtyRef}
              onRequestDiscard={promptDiscardEdit}
              onRequestClose={requestCloseEdit}
              onSavedClose={handleSavedClose}
              onConflict={(nextConflict) => setConflictState(nextConflict)}
            />
          </aside>
        </div>
      ) : (
        sitesListContent
      )}

      <Sheet
        open={
          Boolean(editingSite) &&
          !isXlDesktop &&
          !conflictState &&
          !presetTargetSite &&
          !deletingSite &&
          !dockerDialogOpen &&
          !exposeWizardOpen
        }
        onOpenChange={(open) => {
          if (!open) {
            requestCloseEdit();
          }
        }}
      >
        <SheetContent
          side="right"
          showCloseButton={false}
          className="flex w-[min(94vw,440px)] flex-col gap-0 overflow-hidden p-0 sm:max-w-[440px]"
        >
          <SheetHeader className="sr-only">
            <SheetTitle>{sitesI18n("editTitle")}</SheetTitle>
            <SheetDescription>{sitesI18n("editDescription")}</SheetDescription>
          </SheetHeader>
          {editingSite && !isXlDesktop && (
            <EditSiteDialogContent
              key={editDraftKey}
              site={editingSite}
              draftKey={editDraftKey}
              draft={editDraft}
              onDraftChange={setEditDraft}
              config={config}
              certificateInfos={certificateInfos}
              dirtyRef={editDirtyRef}
              onRequestDiscard={promptDiscardEdit}
              onRequestClose={requestCloseEdit}
              onSavedClose={handleSavedClose}
              onConflict={(nextConflict) => setConflictState(nextConflict)}
            />
          )}
        </SheetContent>
      </Sheet>

      <AlertDialog
        open={discardEditOpen}
        onOpenChange={(open) => {
          setDiscardEditOpen(open);
          if (!open) {
            pendingDiscardActionRef.current = null;
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {commonI18n("discardChangesTitle", {
                defaultValue: "Discard unsaved changes?",
              })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {commonI18n("discardChangesDesc", {
                defaultValue: "Closing now will discard your unsaved edits.",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="cursor-pointer">
              {commonI18n("cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              className="cursor-pointer"
              onClick={() => {
                const action = pendingDiscardActionRef.current;
                pendingDiscardActionRef.current = null;
                editDirtyRef.current = false;
                setDiscardEditOpen(false);
                if (action) {
                  action();
                } else {
                  setEditDraft(null);
                  setEditingSiteId(null);
                }
              }}
            >
              {commonI18n("confirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <PluginPresetDialog
        hideTrigger
        open={Boolean(presetTargetSite)}
        onOpenChange={(nextOpen) => {
          if (!nextOpen) {
            setPresetTargetSiteId(null);
          }
        }}
        defaultLocations={
          presetTargetSite ? presetTargetSite.locations.map((l) => l.name) : []
        }
      />

      <Dialog
        open={Boolean(deletingSite)}
        onOpenChange={(open) => {
          if (!open) {
            setDeletingSiteId(null);
          }
        }}
      >
        <DialogContent className="flex max-h-[90dvh] flex-col gap-0 overflow-hidden p-0 sm:max-w-xl">
          {deletingSite && (
            <DeleteSiteDialogContent
              key={deletingSite.id}
              site={deletingSite}
              config={config}
              certificateInfos={certificateInfos}
              onClose={() => setDeletingSiteId(null)}
              onDeleted={() => {
                if (deletingSite.id === editingSiteId) {
                  editDirtyRef.current = false;
                  setEditDraft(null);
                  setEditingSiteId(null);
                }
              }}
              onConflict={(nextConflict) => setConflictState(nextConflict)}
            />
          )}
        </DialogContent>
      </Dialog>

      <ConfigConflictDialog
        open={Boolean(conflictState)}
        onOpenChange={(open) => {
          if (!open) {
            setConflictState(null);
          }
        }}
        conflict={conflictState?.conflict || null}
        action={conflictState?.action || "save"}
        pendingPayload={conflictState?.pendingPayload}
        busy={conflictBusy}
        onReload={async () => {
          setConflictBusy(true);
          try {
            await reloadLatest();
            await getCertificateInfos().catch(() => undefined);
            setConflictState(null);
            setEditDraft(null);
            setEditSeq((n) => n + 1);
          } finally {
            setConflictBusy(false);
          }
        }}
        onForce={async () => {
          if (!conflictState) {
            return;
          }
          setConflictBusy(true);
          try {
            await runForceWrite(conflictState.retry);
            setConflictState(null);
          } catch (err) {
            toast.error(
              conflictState.failTitle ||
                (conflictState.action === "remove"
                  ? sitesI18n("deleteFail")
                  : sitesI18n("editFail")),
              {
                description: formatError(err),
              },
            );
          } finally {
            setConflictBusy(false);
          }
        }}
      />

      <DockerDiscoveryDialog
        open={dockerDialogOpen}
        readOnly={basicInfo.read_only}
        dockerLoading={dockerLoading}
        dockerResponse={dockerResponse}
        dockerError={dockerError}
        onOpenChange={setDockerDialogOpen}
        onRefresh={() => void fetchDockerContainers()}
        onExpose={(plan) => {
          setDockerDialogOpen(false);
          setExposePlan(plan);
          setExposeWizardOpen(true);
        }}
      />

      <QuickSiteWizard
        hideTrigger
        open={exposeWizardOpen}
        onOpenChange={(nextOpen) => {
          setExposeWizardOpen(nextOpen);
          if (!nextOpen) {
            setExposePlan(null);
          }
        }}
        defaultScenario="proxy"
        initialName={exposePlan?.name}
        initialUpstreams={exposePlan?.upstream}
        initialDomains={exposePlan?.domains}
      />
    </PageShell>
  );
}
