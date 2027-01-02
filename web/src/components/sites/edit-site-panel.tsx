import React from "react";
import { LoaderCircle, X } from "lucide-react";
import { useBlocker } from "react-router-dom";
import { toast } from "sonner";
import { useShallow } from "zustand/react/shallow";
import {
  notifySiteBatchResultToast,
  type ConflictPromptState,
} from "@/components/sites/site-toast";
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
import {
  areSiteDraftsEqual,
  buildSiteEditDraft,
  isSiteDraftDirty,
  type SiteEditDraft,
} from "@/helpers/locations-upstreams";
import {
  buildSiteEditOperations,
  inspectSiteEditDefaults,
  normalizeUpstreamAddressesList,
  splitDomainList,
  type ConfigData,
  type DerivedSite,
  type SiteConfigWriteOperation,
  type SiteTlsMode,
} from "@/helpers/sites";
import { formatError } from "@/helpers/util";
import { useI18n } from "@/i18n";
import useBasicState from "@/states/basic";
import useConfigState, {
  isConfigConflictError,
  type BatchDeleteOp,
  type BatchUpsertOp,
  type CertificateInfo,
  type ConfigDiffResult,
} from "@/states/config";

export function EditSiteDialogContent({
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
              <Select
                value={targetLocation}
                onValueChange={handleLocationChange}
              >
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
              <Label htmlFor="site-edit-path">
                {sitesI18n("editPathLabel")}
              </Label>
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
                  {sitesI18n("editUpstreamsLabel", {
                    name: activeUpstreamName,
                  })}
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
                {sitesI18n("editTlsAcmeLinked", {
                  name: site.certificate.name,
                })}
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
