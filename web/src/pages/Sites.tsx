import React from "react";
import { Link, useBlocker, useSearchParams } from "react-router-dom";
import { useShallow } from "zustand/react/shallow";
import { toast } from "sonner";
import {
  AlertTriangle,
  ArrowRight,
  Container,
  FileUp,
  FolderOpen,
  Globe,
  Layers,
  LoaderCircle,
  Lock,
  Pencil,
  Play,
  PlugZap,
  RefreshCw,
  Search,
  Server as ServerIcon,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";
import { PageShell } from "@/components/page-shell";
import { LoadingPage } from "@/components/loading";
import { QuickSiteWizard } from "@/components/quick-site-wizard";
import { PluginPresetDialog } from "@/components/plugin-preset-dialog";
import { HoldDeleteButton } from "@/components/hold-delete-button";
import { ConfigConflictDialog } from "@/components/config-conflict-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardHeader,
} from "@/components/ui/card";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import { useI18n } from "@/i18n";
import request from "@/helpers/request";
import { daysUntil, formatError } from "@/helpers/util";
import {
  deriveContainerExposePlan,
  formatDockerPorts,
  isContainerExposed,
  type ContainerExposePlan,
  type DockerContainersResponse,
} from "@/helpers/docker";
import {
  buildSiteEditOperations,
  computeSiteDeletePlan,
  deriveSitesFromConfig,
  getUnmountedLocationNames,
  inspectSiteEditDefaults,
  normalizeUpstreamAddressesList,
  splitDomainList,
  suggestSiteTestRouteParams,
  type ConfigData,
  type DerivedSite,
  type SiteConfigWriteOperation,
  type SiteDeletePlan,
  type SiteEditDefaults,
  type SiteHealthTone,
  type SiteTlsMode,
} from "@/helpers/sites";
import useConfigState, {
  hasDiffRestartRequired,
  isConfigConflictError,
  type BatchDeleteOp,
  type BatchUpsertOp,
  type CertificateInfo,
  type ConfigConflictDetail,
  type ConfigDiffResult,
} from "@/states/config";
import useBasicState from "@/states/basic";
import {
  CERTIFICATES,
  CONFIG,
  DIAGNOSTICS,
  LOCATIONS,
  PLUGINS,
  SERVERS,
  UPSTREAMS,
} from "@/routers";

type SiteFilterMode = "all" | "tls" | "attention" | "catchAll";

function notifySiteBatchResultToast({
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

interface SiteEditDraft {
  key: string;
  targetLocation: string;
  domainsInput: string;
  path: string;
  upstreamAddrsInput: string;
  cleanedUrls: boolean;
  tlsMode: SiteTlsMode;
  existingCertName: string;
  tlsCert: string;
  tlsKey: string;
  enableCompression: boolean;
  enableSecurityHeaders: boolean;
  enableAutoBan: boolean;
  dirty?: boolean;
}

function buildSiteEditDraft(
  key: string,
  defaults: SiteEditDefaults,
  existingCertNames: string[],
): SiteEditDraft {
  return {
    key,
    targetLocation: defaults.targetLocation,
    domainsInput: defaults.domains.join(", "),
    path: defaults.path,
    upstreamAddrsInput: defaults.upstreamAddrs.join(", "),
    cleanedUrls: false,
    tlsMode: defaults.tlsMode,
    existingCertName: defaults.existingCertName || existingCertNames[0] || "",
    tlsCert: defaults.tlsCert,
    tlsKey: defaults.tlsKey,
    enableCompression: defaults.enableCompression,
    enableSecurityHeaders: defaults.enableSecurityHeaders,
    enableAutoBan: defaults.enableAutoBan,
    dirty: false,
  };
}

function isSiteDraftDirty(
  draft: Pick<
    SiteEditDraft,
    | "domainsInput"
    | "path"
    | "upstreamAddrsInput"
    | "tlsMode"
    | "existingCertName"
    | "tlsCert"
    | "tlsKey"
    | "enableCompression"
    | "enableSecurityHeaders"
    | "enableAutoBan"
  >,
  baselineDefaults: SiteEditDefaults,
  existingCertNames: string[],
): boolean {
  const baselineDomains = baselineDefaults.domains.join(", ");
  const baselineUpstreams = baselineDefaults.upstreamAddrs.join(", ");
  const baselineExistingCert =
    baselineDefaults.existingCertName || existingCertNames[0] || "";
  return (
    draft.domainsInput.trim() !== baselineDomains.trim() ||
    draft.path.trim() !== baselineDefaults.path.trim() ||
    draft.upstreamAddrsInput.trim() !== baselineUpstreams.trim() ||
    draft.tlsMode !== baselineDefaults.tlsMode ||
    (draft.tlsMode === "existing" &&
      draft.existingCertName !== baselineExistingCert) ||
    (draft.tlsMode === "custom" &&
      (draft.tlsCert.trim() !== baselineDefaults.tlsCert.trim() ||
        draft.tlsKey.trim() !== baselineDefaults.tlsKey.trim())) ||
    draft.enableCompression !== baselineDefaults.enableCompression ||
    draft.enableSecurityHeaders !== baselineDefaults.enableSecurityHeaders ||
    draft.enableAutoBan !== baselineDefaults.enableAutoBan
  );
}

function areSiteDraftsEqual(a: SiteEditDraft, b: SiteEditDraft): boolean {
  return (
    a.key === b.key &&
    a.targetLocation === b.targetLocation &&
    a.domainsInput === b.domainsInput &&
    a.path === b.path &&
    a.upstreamAddrsInput === b.upstreamAddrsInput &&
    a.cleanedUrls === b.cleanedUrls &&
    a.tlsMode === b.tlsMode &&
    a.existingCertName === b.existingCertName &&
    a.tlsCert === b.tlsCert &&
    a.tlsKey === b.tlsKey &&
    a.enableCompression === b.enableCompression &&
    a.enableSecurityHeaders === b.enableSecurityHeaders &&
    a.enableAutoBan === b.enableAutoBan &&
    Boolean(a.dirty) === Boolean(b.dirty)
  );
}

interface ConflictPromptState {
  conflict: ConfigConflictDetail;
  action: "save" | "remove";
  failTitle?: string;
  pendingPayload?: Record<string, unknown>;
  retry: () => Promise<void>;
}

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

function formatDate(tsSeconds: number): string {
  const date = new Date(tsSeconds * 1000);
  const pad = (n: number) => n.toString().padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

function healthDotStyle(tone: SiteHealthTone): string {
  switch (tone) {
    case "healthy":
      return "bg-ok";
    case "degraded":
      return "bg-warn";
    case "down":
      return "bg-down";
    case "static":
      return "bg-muted-foreground/60";
  }
}

function siteNeedsAttention(site: DerivedSite): boolean {
  if (site.healthTone === "down" || site.healthTone === "degraded") {
    return true;
  }
  if (site.certificate) {
    if (!site.certificate.valid) {
      return true;
    }
    if (
      typeof site.certificate.notAfter === "number" &&
      daysUntil(site.certificate.notAfter) <= 30
    ) {
      return true;
    }
  }
  if (site.servers.some((s) => s.tls) && !site.certificate) {
    return true;
  }
  return false;
}

function siteMatchesKeyword(
  site: DerivedSite,
  keyword: string,
  config: ConfigData,
): boolean {
  if (!keyword) {
    return true;
  }
  const haystack: string[] = [
    site.id,
    ...site.domains,
    ...site.servers.flatMap((s) => [s.name, s.addr]),
    ...site.locations.flatMap((l) => [
      l.name,
      l.path,
      l.upstream,
      ...l.plugins,
    ]),
    ...site.upstreams.flatMap((u) => [u.name, ...u.addrs]),
  ];
  if (site.certificate) {
    haystack.push(site.certificate.name, site.certificate.mode);
  }
  for (const loc of site.locations) {
    for (const pluginName of loc.plugins) {
      const pluginConf = config.plugins?.[pluginName];
      if (pluginConf && typeof pluginConf.category === "string") {
        haystack.push(pluginConf.category);
      }
      if (pluginConf && typeof pluginConf.path === "string") {
        haystack.push(pluginConf.path);
      }
    }
  }
  return haystack.some((item) => item.toLowerCase().includes(keyword));
}

function EditSiteDialogContent({
  site,
  draftKey,
  draft,
  onDraftChange,
  config,
  certificateInfos,
  dirtyRef,
  onRequestDiscard,
  onRequestClose,
  onSavedClose,
  onConflict,
}: {
  site: DerivedSite;
  draftKey: string;
  draft: SiteEditDraft | null;
  onDraftChange: (draft: SiteEditDraft) => void;
  config: ConfigData;
  certificateInfos: Record<string, CertificateInfo>;
  dirtyRef: React.MutableRefObject<boolean>;
  onRequestDiscard: (action: () => void) => void;
  onRequestClose: () => void;
  onSavedClose: (savedDomains?: string[]) => void;
  onConflict: (state: ConflictPromptState) => void;
}) {
  const sitesI18n = useI18n("sites");
  const commonI18n = useI18n();
  const [batchUpdate, getCertificateInfos, clearPendingRestart] =
    useConfigState(
      useShallow((state) => [
        state.batchUpdate,
        state.getCertificateInfos,
        state.clearPendingRestart,
      ]),
    );
  const [basicInfo, restartProcess, fetchBasicInfo] = useBasicState(
    useShallow((state) => [state.data, state.restart, state.fetch]),
  );

  const initialDefaults = React.useMemo(
    () => inspectSiteEditDefaults(config, site),
    [config, site],
  );
  const existingCertNames = React.useMemo(
    () => Object.keys(config.certificates || {}).sort(),
    [config.certificates],
  );

  const activeDraft: SiteEditDraft = React.useMemo(() => {
    if (draft && draft.key === draftKey) {
      return draft;
    }
    return buildSiteEditDraft(draftKey, initialDefaults, existingCertNames);
  }, [draft, draftKey, initialDefaults, existingCertNames]);

  const {
    targetLocation,
    domainsInput,
    path,
    upstreamAddrsInput,
    cleanedUrls,
    tlsMode,
    existingCertName,
    tlsCert,
    tlsKey,
    enableCompression,
    enableSecurityHeaders,
    enableAutoBan,
  } = activeDraft;

  const [saving, setSaving] = React.useState(false);

  const baselineDefaults = React.useMemo(
    () => inspectSiteEditDefaults(config, site, targetLocation),
    [config, site, targetLocation],
  );
  const updateDraft = (patch: Partial<SiteEditDraft>) => {
    const nextDraft: SiteEditDraft = {
      ...activeDraft,
      ...patch,
      key: draftKey,
    };
    nextDraft.dirty = isSiteDraftDirty(
      nextDraft,
      baselineDefaults,
      existingCertNames,
    );
    onDraftChange(nextDraft);
  };

  const isDirty = isSiteDraftDirty(
    activeDraft,
    baselineDefaults,
    existingCertNames,
  );
  const leavingOnPurpose = React.useRef(false);
  const prevBaselineRef = React.useRef({
    defaults: baselineDefaults,
    certNames: existingCertNames,
  });
  const checkedMountDraftRef = React.useRef(false);

  React.useEffect(() => {
    return () => {
      dirtyRef.current = false;
    };
  }, [dirtyRef]);

  React.useEffect(() => {
    const prev = prevBaselineRef.current;
    const baselineChanged =
      prev.defaults !== baselineDefaults ||
      prev.certNames !== existingCertNames;
    prevBaselineRef.current = {
      defaults: baselineDefaults,
      certNames: existingCertNames,
    };
    const shouldCheckOnMount = !checkedMountDraftRef.current;
    checkedMountDraftRef.current = true;
    if (
      (baselineChanged || shouldCheckOnMount) &&
      draft?.key === draftKey &&
      !draft.dirty &&
      !dirtyRef.current
    ) {
      const synced = buildSiteEditDraft(
        draftKey,
        baselineDefaults,
        existingCertNames,
      );
      if (!areSiteDraftsEqual(draft, synced)) {
        onDraftChange(synced);
      }
    }
  }, [
    baselineDefaults,
    dirtyRef,
    draft,
    draftKey,
    existingCertNames,
    onDraftChange,
  ]);

  React.useEffect(() => {
    dirtyRef.current = isDirty;
  }, [dirtyRef, isDirty]);

  React.useEffect(() => {
    if (!isDirty) {
      return;
    }
    const confirmClose = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", confirmClose);
    return () => window.removeEventListener("beforeunload", confirmClose);
  }, [isDirty]);

  const blocker = useBlocker(
    ({ currentLocation, nextLocation }) =>
      isDirty &&
      !leavingOnPurpose.current &&
      currentLocation.pathname + currentLocation.search !==
        nextLocation.pathname + nextLocation.search,
  );

  const activeLocMeta =
    site.locations.find((l) => l.name === targetLocation) || site.locations[0];
  const activeUpstreamName = activeLocMeta?.upstream || "";

  const handleLocationChange = (nextLocName: string) => {
    if (nextLocName === targetLocation) {
      return;
    }
    onRequestDiscard(() => {
      const nextDefaults = inspectSiteEditDefaults(config, site, nextLocName);
      onDraftChange(
        buildSiteEditDraft(draftKey, nextDefaults, existingCertNames),
      );
    });
  };

  const handleUpstreamBlur = () => {
    const rawItems = upstreamAddrsInput
      .split(/[\n,]+/)
      .map((item) => item.trim())
      .filter(Boolean);
    const { addrs, cleanedScheme } = normalizeUpstreamAddressesList(rawItems);
    if (cleanedScheme) {
      updateDraft({
        upstreamAddrsInput: addrs.join(", "),
        cleanedUrls: true,
      });
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (saving) {
      return;
    }

    const domains = splitDomainList(domainsInput);
    const rawUpstreamList = upstreamAddrsInput
      .split(/[\n,]+/)
      .map((item) => item.trim())
      .filter(Boolean);
    const normalizedUpstreams = normalizeUpstreamAddressesList(rawUpstreamList);
    if (normalizedUpstreams.cleanedScheme) {
      updateDraft({
        upstreamAddrsInput: normalizedUpstreams.addrs.join(", "),
        cleanedUrls: true,
      });
    }

    if (activeUpstreamName && normalizedUpstreams.addrs.length === 0) {
      toast.error(sitesI18n("editUpstreamsRequired"));
      return;
    }
    if (
      (tlsMode === "acme" || tlsMode === "local_ca") &&
      domains.length === 0
    ) {
      toast.error(sitesI18n("editDomainsRequiredForTls"));
      return;
    }
    if (tlsMode === "existing" && !existingCertName) {
      toast.error(sitesI18n("editExistingCertRequired"));
      return;
    }
    if (tlsMode === "custom" && (!tlsCert.trim() || !tlsKey.trim())) {
      toast.error(sitesI18n("editCustomTlsRequired"));
      return;
    }

    const ops = buildSiteEditOperations(
      config,
      site,
      {
        domains,
        targetLocation,
        path,
        upstreamAddrs: normalizedUpstreams.addrs,
        tlsMode,
        existingCertName,
        tlsCert,
        tlsKey,
        enableCompression,
        enableSecurityHeaders,
        enableAutoBan,
      },
      certificateInfos,
    );

    if (ops.length === 0) {
      toast.info(sitesI18n("editNoChanges"));
      onSavedClose();
      return;
    }

    const upserts: BatchUpsertOp[] = ops
      .filter(
        (
          op,
        ): op is SiteConfigWriteOperation & {
          data: Record<string, unknown>;
        } => op.action === "update" && Boolean(op.data),
      )
      .map((op) => ({
        category: op.category,
        name: op.name,
        config: op.data,
      }));
    const deletes: BatchDeleteOp[] = ops
      .filter((op) => op.action === "remove")
      .map((op) => ({
        category: op.category,
        name: op.name,
      }));

    const runSave = async (): Promise<ConfigDiffResult> => {
      const diffResult = await batchUpdate({
        upserts,
        deletes,
        remark: `edit site ${site.id}`,
      });
      await getCertificateInfos().catch(() => undefined);
      return diffResult;
    };

    setSaving(true);
    leavingOnPurpose.current = true;
    try {
      const diffResult = await runSave();
      dirtyRef.current = false;
      notifySiteBatchResultToast({
        diffResult,
        successMessage: sitesI18n("editSuccess"),
        readOnly: basicInfo.read_only,
        restartUnsupported: basicInfo.restart_unsupported,
        restartProcess,
        fetchBasicInfo,
        clearPendingRestart,
        commonI18n,
      });
      onSavedClose(domains);
    } catch (err) {
      if (isConfigConflictError(err)) {
        const failedOp = ops.find(
          (op) =>
            op.category === err.data.category && op.name === err.data.name,
        );
        onConflict({
          conflict: err.data,
          action: failedOp?.action === "remove" ? "remove" : "save",
          failTitle: sitesI18n("editFail"),
          pendingPayload: failedOp?.data,
          retry: async () => {
            const diffResult = await runSave();
            notifySiteBatchResultToast({
              diffResult,
              successMessage: sitesI18n("editSuccess"),
              readOnly: basicInfo.read_only,
              restartUnsupported: basicInfo.restart_unsupported,
              restartProcess,
              fetchBasicInfo,
              clearPendingRestart,
              commonI18n,
            });
            onSavedClose(domains);
          },
        });
      } else {
        toast.error(sitesI18n("editFail"), {
          description: formatError(err),
        });
      }
    } finally {
      leavingOnPurpose.current = false;
      setSaving(false);
    }
  };

  const titleSite = site.isCatchAll
    ? site.id
    : site.domains.join(", ") || site.id;

  const tlsOptions: {
    value: SiteTlsMode;
    label: string;
    detail?: string;
  }[] = [
    {
      value: "acme",
      label: sitesI18n("editTlsAcme"),
      detail: site.certificate
        ? sitesI18n("editTlsAcmeLinked", { name: site.certificate.name })
        : undefined,
    },
    { value: "none", label: sitesI18n("editTlsNone") },
    { value: "local_ca", label: sitesI18n("editTlsLocalCa") },
    { value: "existing", label: sitesI18n("editTlsExisting") },
    { value: "custom", label: sitesI18n("editTlsCustom") },
  ];

  const isMultiLocation = site.locations.length > 1;
  const routeScopeBadge =
    isMultiLocation && targetLocation ? (
      <span
        title={sitesI18n("editScopeRoute", { location: targetLocation })}
        className="machine max-w-[200px] shrink-0 truncate rounded border border-signal/35 bg-signal/[0.08] px-1.5 py-0.5 text-[10.5px] font-medium text-signal"
      >
        {sitesI18n("editScopeRoute", { location: targetLocation })}
      </span>
    ) : null;
  const siteScopeBadge = isMultiLocation ? (
    <span className="shrink-0 rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[10.5px] font-medium text-muted-foreground dark:bg-input-surface">
      {sitesI18n("editScopeSiteWide")}
    </span>
  ) : null;

  return (
    <>
      <form
        onSubmit={handleSubmit}
        className="flex min-h-0 flex-1 flex-col overflow-hidden"
      >
      <div className="flex shrink-0 items-start justify-between gap-3 border-b border-border bg-surface-subtle px-5 py-3.5">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-sm font-semibold text-foreground">
              {sitesI18n("editTitle")}
            </h2>
            <span
              title={titleSite}
              className="machine max-w-[200px] truncate rounded border border-border bg-card px-1.5 py-0.5 text-[11px] text-muted-foreground dark:bg-input-surface"
            >
              {titleSite}
            </span>
          </div>
          <p className="text-xs leading-relaxed text-muted-foreground">
            {sitesI18n("editDescription")}
          </p>
        </div>
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          aria-label={commonI18n("cancel")}
          onClick={onRequestClose}
          className="shrink-0 text-muted-foreground hover:text-foreground"
        >
          <X className="size-4" />
        </Button>
      </div>

      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain px-5 py-4">
        {isMultiLocation && (
          <div className="space-y-1.5">
            <Label htmlFor="site-edit-location">
              {sitesI18n("editLocationLabel")}
            </Label>
            <Select value={targetLocation} onValueChange={handleLocationChange}>
              <SelectTrigger id="site-edit-location" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {site.locations.map((loc) => (
                  <SelectItem key={loc.name} value={loc.name}>
                    {loc.name} ({loc.path})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        )}

        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Label htmlFor="site-edit-domains" className="min-w-0 flex-1">
              {sitesI18n("editDomainsLabel")}
            </Label>
            {siteScopeBadge}
          </div>
          <Input
            id="site-edit-domains"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            className="machine"
            value={domainsInput}
            onChange={(e) => updateDraft({ domainsInput: e.target.value })}
            placeholder={sitesI18n("editDomainsPlaceholder")}
          />
        </div>

        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Label htmlFor="site-edit-path">{sitesI18n("editPathLabel")}</Label>
            {routeScopeBadge ??
              (targetLocation && (
                <span
                  title={targetLocation}
                  className="machine max-w-[180px] truncate rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-muted-foreground dark:bg-input-surface"
                >
                  {targetLocation}
                </span>
              ))}
          </div>
          <Input
            id="site-edit-path"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            className="machine"
            value={path}
            onChange={(e) => updateDraft({ path: e.target.value })}
            placeholder={sitesI18n("editPathPlaceholder")}
          />
        </div>

        {activeUpstreamName ? (
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Label htmlFor="site-edit-upstreams" className="min-w-0 flex-1">
                {sitesI18n("editUpstreamsLabel", { name: activeUpstreamName })}
              </Label>
              {routeScopeBadge}
            </div>
            <Textarea
              id="site-edit-upstreams"
              rows={2}
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              className="machine text-base sm:text-xs"
              value={upstreamAddrsInput}
              onChange={(e) => {
                updateDraft({
                  upstreamAddrsInput: e.target.value,
                  ...(cleanedUrls ? { cleanedUrls: false } : {}),
                });
              }}
              onBlur={handleUpstreamBlur}
              placeholder={sitesI18n("editUpstreamsPlaceholder")}
            />
            {cleanedUrls && (
              <p className="text-[11.5px] text-signal">
                {sitesI18n("editCleanedUrlsNotice")}
              </p>
            )}
          </div>
        ) : (
          <div className="space-y-1.5 rounded-md border border-border bg-surface-subtle/50 px-3 py-2 text-xs text-muted-foreground">
            {routeScopeBadge && (
              <div className="flex justify-end">{routeScopeBadge}</div>
            )}
            <p>{sitesI18n("editUpstreamsStaticHint")}</p>
          </div>
        )}

        <Separator />

        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Label htmlFor="site-edit-tls-mode">
              {sitesI18n("editTlsModeLabel")}
            </Label>
            {siteScopeBadge}
          </div>
          <Select
            value={tlsMode}
            onValueChange={(value) =>
              updateDraft({ tlsMode: value as SiteTlsMode })
            }
          >
            <SelectTrigger id="site-edit-tls-mode" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {tlsOptions.map((opt) => (
                <SelectItem key={opt.value} value={opt.value}>
                  {opt.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          {tlsMode === "acme" && site.certificate && (
            <p
              className="machine truncate text-[11px] text-muted-foreground"
              title={sitesI18n("editTlsAcmeLinked", {
                name: site.certificate.name,
              })}
            >
              {sitesI18n("editTlsAcmeLinked", { name: site.certificate.name })}
            </p>
          )}

          {tlsMode === "existing" && (
            <div className="space-y-1.5 pt-1">
              <Label htmlFor="site-edit-existing-cert">
                {sitesI18n("editExistingCertLabel")}
              </Label>
              {existingCertNames.length > 0 ? (
                <Select
                  value={existingCertName}
                  onValueChange={(value) =>
                    updateDraft({ existingCertName: value })
                  }
                >
                  <SelectTrigger
                    id="site-edit-existing-cert"
                    className="w-full"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {existingCertNames.map((certName) => {
                      const cert = config.certificates?.[certName];
                      return (
                        <SelectItem key={certName} value={certName}>
                          {certName}
                          {cert?.domains ? ` (${cert.domains})` : ""}
                        </SelectItem>
                      );
                    })}
                  </SelectContent>
                </Select>
              ) : (
                <p className="text-xs text-muted-foreground">
                  {sitesI18n("editExistingCertEmpty")}
                </p>
              )}
            </div>
          )}

          {tlsMode === "custom" && (
            <div className="grid gap-3 pt-1 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="site-edit-cert">
                  {sitesI18n("editTlsCertLabel")}
                </Label>
                <Textarea
                  id="site-edit-cert"
                  rows={3}
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  className="machine text-base sm:text-xs"
                  value={tlsCert}
                  onChange={(e) => updateDraft({ tlsCert: e.target.value })}
                  placeholder="/etc/ssl/fullchain.pem"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="site-edit-key">
                  {sitesI18n("editTlsKeyLabel")}
                </Label>
                <Textarea
                  id="site-edit-key"
                  rows={3}
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  className="machine text-base sm:text-xs"
                  value={tlsKey}
                  onChange={(e) => updateDraft({ tlsKey: e.target.value })}
                  placeholder="/etc/ssl/privkey.pem"
                />
              </div>
            </div>
          )}

          {tlsMode === "local_ca" && (
            <p className="text-xs text-muted-foreground">
              {sitesI18n("editLocalCaHint")}
            </p>
          )}

          {tlsMode !== "none" && (
            <p className="text-xs text-muted-foreground">
              {sitesI18n("editTlsEnableHint")}
            </p>
          )}
        </div>

        <Separator />

        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="region-label">{sitesI18n("editPluginsTitle")}</p>
            {routeScopeBadge}
          </div>

          <div className="flex items-start justify-between gap-3 rounded-lg border border-border bg-surface-subtle/40 px-3 py-2.5 dark:bg-input-surface/60">
            <div className="min-w-0">
              <Label
                htmlFor="site-edit-compression"
                className="cursor-pointer text-xs font-medium text-foreground"
              >
                {sitesI18n("editCompressionLabel")}
              </Label>
              <p className="mt-0.5 text-[11.5px] text-muted-foreground">
                {sitesI18n("editCompressionHint")}
              </p>
            </div>
            <Switch
              id="site-edit-compression"
              className="mt-0.5 shrink-0"
              checked={enableCompression}
              onCheckedChange={(checked) =>
                updateDraft({ enableCompression: checked })
              }
            />
          </div>

          <div className="flex items-start justify-between gap-3 rounded-lg border border-border bg-surface-subtle/40 px-3 py-2.5 dark:bg-input-surface/60">
            <div className="min-w-0">
              <Label
                htmlFor="site-edit-security-headers"
                className="cursor-pointer text-xs font-medium text-foreground"
              >
                {sitesI18n("editSecurityHeadersLabel")}
              </Label>
              <p className="mt-0.5 text-[11.5px] text-muted-foreground">
                {sitesI18n("editSecurityHeadersHint")}
              </p>
            </div>
            <Switch
              id="site-edit-security-headers"
              className="mt-0.5 shrink-0"
              checked={enableSecurityHeaders}
              onCheckedChange={(checked) =>
                updateDraft({ enableSecurityHeaders: checked })
              }
            />
          </div>

          <div className="flex items-start justify-between gap-3 rounded-lg border border-border bg-surface-subtle/40 px-3 py-2.5 dark:bg-input-surface/60">
            <div className="min-w-0">
              <Label
                htmlFor="site-edit-auto-ban"
                className="cursor-pointer text-xs font-medium text-foreground"
              >
                {sitesI18n("editAutoBanLabel")}
              </Label>
              <p className="mt-0.5 text-[11.5px] text-muted-foreground">
                {sitesI18n("editAutoBanHint")}
              </p>
            </div>
            <Switch
              id="site-edit-auto-ban"
              className="mt-0.5 shrink-0"
              checked={enableAutoBan}
              onCheckedChange={(checked) =>
                updateDraft({ enableAutoBan: checked })
              }
            />
          </div>
        </div>
      </div>

      <div className="flex shrink-0 items-center justify-between gap-2 border-t border-border bg-surface-subtle px-5 py-3">
        <Button
          type="button"
          variant="outline"
          onClick={onRequestClose}
          disabled={saving}
        >
          {commonI18n("cancel")}
        </Button>
        <Button type="submit" disabled={saving}>
          {saving && <LoaderCircle className="size-4 animate-spin" />}
          {sitesI18n("editSave")}
        </Button>
      </div>
    </form>

      <AlertDialog
        open={blocker.state === "blocked"}
        onOpenChange={(open) => {
          if (!open) {
            blocker.reset?.();
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{commonI18n("unsavedTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {commonI18n("unsavedDescription")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel
              className="cursor-pointer"
              onClick={() => blocker.reset?.()}
            >
              {commonI18n("cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              className="cursor-pointer"
              onClick={() => {
                leavingOnPurpose.current = true;
                dirtyRef.current = false;
                blocker.proceed?.();
              }}
            >
              {commonI18n("leave")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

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

function DeleteSiteDialogContent({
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

function SiteCard({
  site,
  config,
  readOnly,
  isEditing = false,
  compactGrid = false,
  onEdit,
  onPresets,
  onDelete,
}: {
  site: DerivedSite;
  config: ConfigData;
  readOnly: boolean;
  isEditing?: boolean;
  compactGrid?: boolean;
  onEdit: (site: DerivedSite) => void;
  onPresets: (site: DerivedSite) => void;
  onDelete: (site: DerivedSite) => void;
}) {
  const sitesI18n = useI18n("sites");
  const [showAllServers, setShowAllServers] = React.useState(false);
  const [showAllRoutes, setShowAllRoutes] = React.useState(false);

  const hasTls = site.servers.some((s) => s.tls);
  const hasHttp = site.servers.some((s) => !s.tls);
  const protocolLabel =
    hasTls && hasHttp
      ? sitesI18n("protocolHttpHttps")
      : hasTls
        ? sitesI18n("protocolHttps")
        : sitesI18n("protocolHttp");

  const healthLabelKey =
    site.healthTone === "healthy"
      ? "healthHealthy"
      : site.healthTone === "degraded"
        ? "healthDegraded"
        : site.healthTone === "down"
          ? "healthDown"
          : "healthStatic";

  const upstreamMap = React.useMemo(
    () => Object.fromEntries(site.upstreams.map((u) => [u.name, u])),
    [site.upstreams],
  );

  const uniquePlugins = React.useMemo(() => {
    const seen = new Set<string>();
    const list: string[] = [];
    for (const loc of site.locations) {
      for (const p of loc.plugins) {
        if (!seen.has(p)) {
          seen.add(p);
          list.push(p);
        }
      }
    }
    return list;
  }, [site.locations]);

  const testRouteParams = suggestSiteTestRouteParams(site);
  const testRouteUrl = `${DIAGNOSTICS}?tab=route-match&server=${encodeURIComponent(testRouteParams.server)}&host=${encodeURIComponent(testRouteParams.host)}&path=${encodeURIComponent(testRouteParams.path)}&autorun=1`;

  const cert = site.certificate;
  const certDays =
    cert && typeof cert.notAfter === "number"
      ? daysUntil(cert.notAfter)
      : undefined;
  const certExpiryTone =
    cert && !cert.valid
      ? "down"
      : certDays !== undefined
        ? certDays <= 7
          ? "down"
          : certDays <= 30
            ? "warn"
            : "ok"
        : "ok";

  const certModeLabel = cert
    ? cert.mode === "acme"
      ? sitesI18n("certModeAcme")
      : cert.mode === "local_ca"
        ? sitesI18n("certModeLocalCa")
        : sitesI18n("certModeCustom")
    : "";

  const certExpiryText =
    cert && typeof cert.notAfter === "number" && certDays !== undefined
      ? certDays < 0
        ? sitesI18n("certExpired", { days: Math.abs(certDays) })
        : certDays === 0
          ? sitesI18n("certExpiresToday")
          : certDays <= 30
            ? sitesI18n("certExpiring", {
                days: certDays,
                date: formatDate(cert.notAfter),
              })
            : sitesI18n("certValid", {
                days: certDays,
                date: formatDate(cert.notAfter),
              })
      : sitesI18n("certConfigured");

  const hasInlineServerTls = site.servers.some((s) =>
    Boolean(config.servers?.[s.name]?.tls_cert?.trim()),
  );

  const showPluginsCol =
    !compactGrid && uniquePlugins.length > 0 && uniquePlugins.length <= 4;
  const maxCollapsedItems = 4;
  const visibleServers =
    showAllServers || site.servers.length <= maxCollapsedItems
      ? site.servers
      : site.servers.slice(0, maxCollapsedItems);
  const hiddenServersCount = site.servers.length - visibleServers.length;
  const visibleLocations =
    showAllRoutes || site.locations.length <= maxCollapsedItems
      ? site.locations
      : site.locations.slice(0, maxCollapsedItems);
  const hiddenRoutesCount = site.locations.length - visibleLocations.length;

  return (
    <Card
      className={cn(
        "gap-0 transition-colors",
        isEditing
          ? "border-signal ring-1 ring-signal/25"
          : "hover:border-foreground/25",
      )}
    >
      <CardHeader className="border-b border-border/70 px-4 py-3.5 sm:px-5">
        <div className="flex flex-wrap items-start justify-between gap-2.5">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              {site.isCatchAll ? (
                <h2 className="machine min-w-0 break-words text-base font-semibold text-foreground">
                  {site.id}
                </h2>
              ) : (
                <h2
                  className="machine min-w-0 break-words text-base font-semibold text-foreground"
                  title={site.domains.join(", ")}
                >
                  {site.domains.join(", ")}
                </h2>
              )}

              <span
                className={cn(
                  "inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium",
                  hasTls
                    ? "border-ok/30 bg-ok/10 text-ok dark:border-border dark:bg-input-surface dark:text-foreground"
                    : "border-border bg-surface-subtle text-muted-foreground dark:bg-input-surface",
                )}
              >
                {hasTls ? (
                  <Lock className="size-3" />
                ) : (
                  <Globe className="size-3" />
                )}
                <span>{protocolLabel}</span>
              </span>

              {site.isCatchAll && (
                <span className="rounded border border-border bg-surface-subtle px-2 py-0.5 text-[11px] text-muted-foreground dark:bg-input-surface">
                  {sitesI18n("catchAllBadge")}
                </span>
              )}

              <span className="inline-flex items-center gap-1.5 text-xs text-foreground">
                <span
                  className={cn(
                    "size-1.5 shrink-0 rounded-full",
                    healthDotStyle(site.healthTone),
                  )}
                />
                <span>{sitesI18n(healthLabelKey)}</span>
              </span>

              {isEditing && (
                <span className="text-[11.5px] font-medium text-signal">
                  {sitesI18n("editingBadge")}
                </span>
              )}
            </div>
          </div>

          <div className="flex min-w-0 max-w-full flex-wrap items-center gap-1.5">
            {!readOnly && (
              <>
                <Button
                  type="button"
                  variant={isEditing ? "default" : "outline"}
                  size="xs"
                  className="h-7 cursor-pointer gap-1 px-2.5 text-xs"
                  onClick={() => onEdit(site)}
                >
                  <Pencil className="size-3" />
                  <span>{sitesI18n("actionEdit")}</span>
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  className="h-7 cursor-pointer gap-1 px-2.5 text-xs"
                  onClick={() => onPresets(site)}
                >
                  <Layers className="size-3" />
                  <span>{sitesI18n("actionPresets")}</span>
                </Button>
              </>
            )}
            <Button
              type="button"
              variant="outline"
              size="xs"
              className="h-7 cursor-pointer gap-1 px-2.5 text-xs"
              asChild
            >
              <Link to={testRouteUrl}>
                <Play className="size-3" />
                <span>{sitesI18n("actionTestRoute")}</span>
              </Link>
            </Button>
            {!readOnly && (
              <Button
                type="button"
                variant="ghost"
                size="xs"
                className="h-7 cursor-pointer gap-1 px-2 text-xs text-destructive hover:bg-destructive/10 hover:text-destructive"
                onClick={() => onDelete(site)}
              >
                <Trash2 className="size-3" />
                <span>{sitesI18n("actionDelete")}</span>
              </Button>
            )}
          </div>
        </div>
      </CardHeader>

      <CardContent className="space-y-3.5 px-4 py-3.5 sm:px-5">
        <div
          className={cn(
            "grid grid-cols-1 gap-4 md:grid-cols-3",
            showPluginsCol && "xl:grid-cols-4",
          )}
        >
          {/* Col 1: Servers */}
          <div className="min-w-0 space-y-1.5">
            <p className="text-[11px] font-medium text-muted-foreground">
              {sitesI18n("serversLabel")}
            </p>
            <div className="space-y-1">
              {visibleServers.map((srv) => (
                <Link
                  key={srv.name}
                  to={`${SERVERS}?name=${encodeURIComponent(srv.name)}`}
                  title={`${srv.name}${srv.addr ? ` (${srv.addr})` : ""}`}
                  className="flex min-w-0 items-center gap-1.5 text-xs text-foreground hover:text-signal"
                >
                  <ServerIcon className="size-3 shrink-0 text-muted-foreground" />
                  <span className="machine min-w-0 truncate font-medium">
                    {srv.name}
                  </span>
                  {srv.addr && (
                    <span
                      title={srv.addr}
                      className="machine max-w-[55%] shrink-0 truncate rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-muted-foreground dark:bg-input-surface"
                    >
                      {srv.addr}
                    </span>
                  )}
                  {srv.tls && <Lock className="size-3 shrink-0 text-ok" />}
                </Link>
              ))}
              {site.servers.length > maxCollapsedItems && (
                <button
                  type="button"
                  onClick={() => setShowAllServers((prev) => !prev)}
                  className="inline-flex cursor-pointer items-center text-[11.5px] font-medium text-primary hover:underline"
                >
                  {showAllServers
                    ? sitesI18n("showLessItems")
                    : sitesI18n("showMoreItems", {
                        count: hiddenServersCount,
                      })}
                </button>
              )}
              <p className="text-[11.5px] text-muted-foreground">
                {protocolLabel}
              </p>
            </div>
          </div>

          {/* Col 2: Routes & Upstreams */}
          <div className="min-w-0 space-y-1.5">
            <p className="text-[11px] font-medium text-muted-foreground">
              {sitesI18n("routesLabel")}
            </p>
            <div className="space-y-1.5">
              {visibleLocations.map((loc) => {
                const upstream = loc.upstream
                  ? upstreamMap[loc.upstream]
                  : undefined;
                const upHealthy = upstream?.healthy;
                const upTotal = upstream?.total;
                const upDotTone: SiteHealthTone = !loc.upstream
                  ? "static"
                  : typeof upTotal === "number" && upTotal > 0
                    ? upHealthy === 0
                      ? "down"
                      : (upHealthy ?? 0) < upTotal
                        ? "degraded"
                        : "healthy"
                    : "healthy";

                const staticDirPlugin = loc.plugins
                  .map((p) => config.plugins?.[p])
                  .find((p) => p?.category === "directory");
                const staticDirPath =
                  typeof staticDirPlugin?.path === "string"
                    ? staticDirPlugin.path
                    : "";

                return (
                  <div key={loc.name} className="min-w-0 space-y-0.5 text-xs">
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                      <Link
                        to={`${LOCATIONS}?name=${encodeURIComponent(loc.name)}`}
                        className="machine inline-flex max-w-full items-center gap-1 font-medium text-foreground hover:text-signal hover:underline"
                        title={`${loc.path} (${loc.name})`}
                      >
                        <span className="truncate">{loc.path}</span>
                      </Link>
                      <span className="text-muted-foreground">→</span>
                      {loc.upstream ? (
                        <Link
                          to={`${UPSTREAMS}?name=${encodeURIComponent(loc.upstream)}`}
                          className="machine inline-flex max-w-full items-center gap-1 font-medium text-signal hover:underline"
                          title={loc.upstream}
                        >
                          <span
                            className={cn(
                              "size-1.5 shrink-0 rounded-full",
                              healthDotStyle(upDotTone),
                            )}
                          />
                          <span className="truncate">{loc.upstream}</span>
                        </Link>
                      ) : (
                        <span className="inline-flex min-w-0 items-center gap-1 text-muted-foreground">
                          <FolderOpen className="size-3 shrink-0" />
                          <span
                            className="truncate"
                            title={staticDirPath || sitesI18n("staticTarget")}
                          >
                            {staticDirPath || sitesI18n("staticTarget")}
                          </span>
                        </span>
                      )}
                      {typeof upHealthy === "number" &&
                        typeof upTotal === "number" && (
                          <span className="figure text-[11px] text-muted-foreground">
                            {upHealthy}/{upTotal}
                          </span>
                        )}
                    </div>
                    {upstream && upstream.addrs.length > 0 && (
                      <p
                        className="machine truncate text-[11.5px] text-muted-foreground"
                        title={upstream.addrs.join(", ")}
                      >
                        {upstream.addrs
                          .map((a) => a.split(" ")[0])
                          .slice(0, 3)
                          .join(", ")}
                        {upstream.addrs.length > 3
                          ? ` +${upstream.addrs.length - 3}`
                          : ""}
                      </p>
                    )}
                  </div>
                );
              })}
              {site.locations.length > maxCollapsedItems && (
                <button
                  type="button"
                  onClick={() => setShowAllRoutes((prev) => !prev)}
                  className="inline-flex cursor-pointer items-center text-[11.5px] font-medium text-primary hover:underline"
                >
                  {showAllRoutes
                    ? sitesI18n("showLessItems")
                    : sitesI18n("showMoreItems", { count: hiddenRoutesCount })}
                </button>
              )}
            </div>
          </div>

          {/* Col 3: HTTPS Certificate */}
          <div className="min-w-0 space-y-1.5">
            <p className="text-[11px] font-medium text-muted-foreground">
              {sitesI18n("tlsLabel")}
            </p>
            {cert ? (
              <div className="space-y-1 text-xs">
                <Link
                  to={`${CERTIFICATES}?name=${encodeURIComponent(cert.name)}`}
                  className="inline-flex max-w-full items-center gap-1 font-medium text-foreground hover:text-signal hover:underline"
                  title={`${cert.name} · ${certModeLabel}`}
                >
                  <ShieldCheck className="size-3.5 shrink-0 text-signal" />
                  <span className="truncate">{certModeLabel}</span>
                  <span className="machine truncate text-muted-foreground">
                    ({cert.name})
                  </span>
                </Link>
                <div className="flex items-center gap-1.5 text-[11.5px]">
                  <span
                    className={cn(
                      "size-1.5 shrink-0 rounded-full",
                      certExpiryTone === "down"
                        ? "bg-down"
                        : certExpiryTone === "warn"
                          ? "bg-warn"
                          : "bg-ok",
                    )}
                  />
                  <span
                    title={certExpiryText}
                    className={cn(
                      "figure truncate",
                      certExpiryTone === "down"
                        ? "text-down"
                        : certExpiryTone === "warn"
                          ? "text-warn"
                          : "text-muted-foreground",
                    )}
                  >
                    {certExpiryText}
                  </span>
                </div>
                {!hasTls && (
                  <p className="inline-flex items-center gap-1 text-[11px] text-warn">
                    <AlertTriangle className="size-3 shrink-0" />
                    <span>{sitesI18n("certUnusedListenerHint")}</span>
                  </p>
                )}
              </div>
            ) : hasTls ? (
              hasInlineServerTls ? (
                <div className="inline-flex items-center gap-1.5 text-xs text-foreground">
                  <ShieldCheck className="size-3.5 shrink-0 text-ok" />
                  <span>{sitesI18n("certInlineTls")}</span>
                </div>
              ) : (
                <div className="inline-flex items-center gap-1.5 text-xs text-warn">
                  <ShieldAlert className="size-3.5 shrink-0" />
                  <span>{sitesI18n("certMissingWarning")}</span>
                </div>
              )
            ) : (
              <p className="text-xs text-muted-foreground">
                {sitesI18n("httpOnly")}
              </p>
            )}
          </div>

          {showPluginsCol && (
            <div className="min-w-0 space-y-1.5">
              <p className="text-[11px] font-medium text-muted-foreground">
                {sitesI18n("pluginsLabel")}
              </p>
              <div className="flex flex-wrap gap-1.5">
                {uniquePlugins.map((pluginName) => {
                  const pluginConf = config.plugins?.[pluginName];
                  const cat =
                    pluginConf && typeof pluginConf.category === "string"
                      ? pluginConf.category
                      : undefined;
                  if (pluginConf) {
                    return (
                      <Link
                        key={pluginName}
                        to={`${PLUGINS}?name=${encodeURIComponent(pluginName)}`}
                        title={cat ? `${pluginName} (${cat})` : pluginName}
                        className="machine inline-flex items-center gap-1 rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-foreground transition-colors hover:border-signal/60 hover:text-signal dark:bg-input-surface"
                      >
                        <PlugZap className="size-2.5 shrink-0 text-muted-foreground" />
                        <span>{pluginName}</span>
                      </Link>
                    );
                  }
                  return (
                    <span
                      key={pluginName}
                      className="machine rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-muted-foreground dark:bg-input-surface"
                    >
                      {pluginName}
                    </span>
                  );
                })}
              </div>
            </div>
          )}
        </div>

        {!showPluginsCol && uniquePlugins.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 border-t border-border-subtle pt-3 text-xs">
            <span className="mr-1 text-[11px] font-medium text-muted-foreground">
              {sitesI18n("pluginsLabel")}
            </span>
            {uniquePlugins.map((pluginName) => {
              const pluginConf = config.plugins?.[pluginName];
              const cat =
                pluginConf && typeof pluginConf.category === "string"
                  ? pluginConf.category
                  : undefined;
              if (pluginConf) {
                return (
                  <Link
                    key={pluginName}
                    to={`${PLUGINS}?name=${encodeURIComponent(pluginName)}`}
                    title={cat ? `${pluginName} (${cat})` : pluginName}
                    className="machine inline-flex items-center gap-1 rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-foreground transition-colors hover:border-signal/60 hover:text-signal dark:bg-input-surface"
                  >
                    <PlugZap className="size-2.5 shrink-0 text-muted-foreground" />
                    <span>{pluginName}</span>
                  </Link>
                );
              }
              return (
                <span
                  key={pluginName}
                  className="machine rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-muted-foreground dark:bg-input-surface"
                >
                  {pluginName}
                </span>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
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
    if (!focusedName || !savedDomains) {
      return;
    }
    const focusedLower = focusedName.toLowerCase();
    if (savedDomains.length === 0) {
      if (
        !(
          editingSite?.isCatchAll &&
          editingSite.id.toLowerCase() === focusedLower
        )
      ) {
        clearFocusedName();
      }
      return;
    }
    const nextIdLower = [...savedDomains].sort().join(",").toLowerCase();
    const stillMatches =
      nextIdLower === focusedLower ||
      savedDomains.some((d) => d.toLowerCase() === focusedLower);
    if (!stillMatches) {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          next.set("name", savedDomains[0]);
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

      <Dialog open={dockerDialogOpen} onOpenChange={setDockerDialogOpen}>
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
                onClick={() => void fetchDockerContainers()}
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
                  const exposeDisabled = basicInfo.read_only || !plan.canExpose;
                  const disabledTitle = basicInfo.read_only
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
                          onClick={() => {
                            setDockerDialogOpen(false);
                            setExposePlan(plan);
                            setExposeWizardOpen(true);
                          }}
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
              onClick={() => setDockerDialogOpen(false)}
            >
              {sitesI18n("dockerClose")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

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
