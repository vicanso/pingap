import React, { useMemo, useState } from "react";
import {
  Container,
  FolderOpen,
  Globe,
  Laptop,
  Layers,
  LoaderCircle,
  Lock,
  Radio,
  Shield,
  Sparkles,
} from "lucide-react";
import { useNavigate } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { useShallow } from "zustand/react/shallow";
import { useI18n } from "@/i18n";
import { CERTIFICATES, DIAGNOSTICS } from "@/routers";
import { CertPreflightPanel } from "@/components/cert-preflight-panel";
import { DockerContainerPicker } from "@/components/quick-site/docker-container-picker";
import {
  QuickSiteVerifyPanel,
  type QuickSiteRouteMatchResponse,
  type SavedVerificationState,
} from "@/components/quick-site/quick-site-verify-panel";
import {
  buildQuickSitePreflightPayload,
  type CertPreflightResponse,
} from "@/helpers/cert-preflight";
import {
  LOCAL_DEV_LISTEN_ADDR_PRESETS,
  LOCAL_DEV_UPSTREAM_PRESETS,
} from "@/helpers/local-ca";
import {
  deriveContainerExposePlan,
  type DockerContainersResponse,
  type LocalDockerContainer,
} from "@/helpers/docker";
import {
  applyWizardScenarioTransition,
  buildQuickSitePreviewItems,
  buildQuickSiteProxyPayload,
  buildQuickSiteScenarioPlan,
  buildWizardBaseline,
  checkQuickSiteNameCollisions,
  DEFAULT_LAN_ALLOW_IPS,
  isWizardFormDirty,
  normalizeUpstreamsList,
  parseBasicAuthAccountLine,
  resolveBatchRestartState,
  resolveEffectiveWizardAddr,
  splitCommaList,
  suggestSiteName,
  toDiagnosticsTestPath,
  type QuickSiteScenario,
  type QuickSiteTlsMode,
  type WizardFormBaseline,
} from "@/helpers/quick-site";
import request from "@/helpers/request";
import useBasicState from "@/states/basic";
import useConfigState from "@/states/config";
import { formatError } from "@/helpers/util";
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { Separator } from "@/components/ui/separator";
import { cn } from "@/lib/utils";

export type { QuickSiteScenario };

interface QuickSiteWizardProps {
  variant?: "default" | "outline";
  size?: "default" | "sm";
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  defaultScenario?: QuickSiteScenario;
  hideTrigger?: boolean;
  initialName?: string;
  initialUpstreams?: string;
  initialDomains?: string;
}

export function QuickSiteWizard({
  variant = "default",
  size = "sm",
  open: openProp,
  onOpenChange: onOpenChangeProp,
  defaultScenario = "proxy",
  hideTrigger = false,
  initialName,
  initialUpstreams,
  initialDomains,
}: QuickSiteWizardProps) {
  const { t } = useTranslation();
  const wizardI18n = useI18n("quickSite");
  const commonI18n = useI18n();
  const navigate = useNavigate();
  const [basicInfo, restartProcess, fetchBasicInfo] = useBasicState(
    useShallow((state) => [state.data, state.restart, state.fetch]),
  );
  const readOnly = basicInfo.read_only;
  const [
    config,
    createQuickSite,
    batchUpdate,
    getCertificateInfos,
    markPendingRestart,
    clearPendingRestart,
  ] = useConfigState(
    useShallow((state) => [
      state.data,
      state.createQuickSite,
      state.batchUpdate,
      state.getCertificateInfos,
      state.markPendingRestart,
      state.clearPendingRestart,
    ]),
  );

  const existingServers = useMemo(
    () => Object.keys(config.servers || {}).sort(),
    [config.servers],
  );

  const [internalOpen, setInternalOpen] = useState(false);
  const open = openProp !== undefined ? openProp : internalOpen;
  const setOpen = (nextOpen: boolean) => {
    if (openProp === undefined) {
      setInternalOpen(nextOpen);
    }
    onOpenChangeProp?.(nextOpen);
  };

  const [submitting, setSubmitting] = useState(false);
  const [nameTouched, setNameTouched] = useState(false);
  const [scenarioChoice, setScenarioChoice] =
    useState<QuickSiteScenario | null>(null);
  const scenario = scenarioChoice ?? defaultScenario;

  const [name, setName] = useState("");
  const [domainsInput, setDomainsInput] = useState("");
  const [upstreamsInput, setUpstreamsInput] = useState("");
  const [cleanedUrls, setCleanedUrls] = useState(false);
  const [dirPath, setDirPath] = useState("");
  const [spaFallback, setSpaFallback] = useState(true);
  const [autoIndex, setAutoIndex] = useState(false);
  const [apiPath, setApiPath] = useState("/api/");
  const [stripApiPrefix, setStripApiPrefix] = useState(false);
  const [authType, setAuthType] = useState<"basic_auth" | "forward_auth">(
    "basic_auth",
  );
  const [basicAuthAccounts, setBasicAuthAccounts] = useState("");
  const [forwardAuthUrl, setForwardAuthUrl] = useState("");
  const [realtimeMode, setRealtimeMode] = useState<"websocket" | "grpc_web">(
    "websocket",
  );
  const [lanAllowIps, setLanAllowIps] = useState(DEFAULT_LAN_ALLOW_IPS);

  const [path, setPath] = useState("/");
  const [serverMode, setServerMode] = useState<"new" | "existing">("new");
  const [existingServer, setExistingServer] = useState("");
  const [addr, setAddr] = useState("");
  const [tlsMode, setTlsMode] = useState<QuickSiteTlsMode>("none");
  const [tlsCert, setTlsCert] = useState("");
  const [tlsKey, setTlsKey] = useState("");
  const [enableProxyHeaders, setEnableProxyHeaders] = useState(true);
  const [enableCompression, setEnableCompression] = useState(true);
  const [enableSecurityHeaders, setEnableSecurityHeaders] = useState(true);

  const [savedInfo, setSavedInfo] = useState<SavedVerificationState | null>(
    null,
  );
  const [restartingNow, setRestartingNow] = useState(false);
  const [restartedNow, setRestartedNow] = useState(false);
  const [verifyingRoute, setVerifyingRoute] = useState(false);
  const [routeVerifyResult, setRouteVerifyResult] =
    useState<QuickSiteRouteMatchResponse | null>(null);
  const [routeVerifyError, setRouteVerifyError] = useState("");

  const [containerPickerOpen, setContainerPickerOpen] = useState(false);
  const [loadingContainers, setLoadingContainers] = useState(false);
  const [dockerResponse, setDockerResponse] =
    useState<DockerContainersResponse | null>(null);
  const [dockerError, setDockerError] = useState("");
  const [selectedContainerId, setSelectedContainerId] = useState<string | null>(
    null,
  );
  const [preflightLoading, setPreflightLoading] = useState(false);
  const [preflightResult, setPreflightResult] =
    useState<CertPreflightResponse | null>(null);
  const [preflightError, setPreflightError] = useState("");
  const [discardConfirmOpen, setDiscardConfirmOpen] = useState(false);
  const [baseline, setBaseline] = useState<WizardFormBaseline>(() =>
    buildWizardBaseline({
      name: initialName,
      upstreams: initialUpstreams,
      domains: initialDomains,
      defaultScenario,
      existingServers,
    }),
  );

  const resetForm = (overrides?: {
    name?: string;
    upstreams?: string;
    domains?: string;
    scenario?: QuickSiteScenario;
  }) => {
    const nextBaseline = buildWizardBaseline({
      ...overrides,
      defaultScenario,
      existingServers,
    });
    setBaseline(nextBaseline);
    setScenarioChoice(overrides?.scenario ?? null);
    setNameTouched(Boolean(overrides?.name));
    setName(nextBaseline.name);
    setDomainsInput(nextBaseline.domainsInput);
    setUpstreamsInput(nextBaseline.upstreamsInput);
    setCleanedUrls(false);
    setDirPath(nextBaseline.dirPath);
    setSpaFallback(nextBaseline.spaFallback);
    setAutoIndex(nextBaseline.autoIndex);
    setApiPath(nextBaseline.apiPath);
    setStripApiPrefix(nextBaseline.stripApiPrefix);
    setAuthType(nextBaseline.authType);
    setBasicAuthAccounts(nextBaseline.basicAuthAccounts);
    setForwardAuthUrl(nextBaseline.forwardAuthUrl);
    setRealtimeMode(nextBaseline.realtimeMode);
    setLanAllowIps(nextBaseline.lanAllowIps);
    setPath(nextBaseline.path);
    setServerMode(nextBaseline.serverMode);
    setExistingServer(nextBaseline.existingServer);
    setAddr(nextBaseline.addr);
    setTlsMode(nextBaseline.tlsMode);
    setTlsCert(nextBaseline.tlsCert);
    setTlsKey(nextBaseline.tlsKey);
    setEnableProxyHeaders(nextBaseline.enableProxyHeaders);
    setEnableCompression(nextBaseline.enableCompression);
    setEnableSecurityHeaders(nextBaseline.enableSecurityHeaders);
    setSavedInfo(null);
    setRestartingNow(false);
    setRestartedNow(false);
    setVerifyingRoute(false);
    setRouteVerifyResult(null);
    setRouteVerifyError("");
    setContainerPickerOpen(false);
    setSelectedContainerId(null);
    setDockerResponse(null);
    setDockerError("");
    setPreflightLoading(false);
    setPreflightResult(null);
    setPreflightError("");
    setDiscardConfirmOpen(false);
  };

  const handleSelectScenario = (nextId: QuickSiteScenario) => {
    const patch = applyWizardScenarioTransition(
      {
        scenario,
        domainsInput,
        name,
        nameTouched,
        upstreamsInput,
        addr,
        tlsMode,
      },
      nextId,
      { initialName, initialUpstreams, initialDomains },
    );
    setScenarioChoice(patch.scenario);
    if (patch.domainsInput !== undefined) setDomainsInput(patch.domainsInput);
    if (patch.name !== undefined) setName(patch.name);
    if (patch.upstreamsInput !== undefined)
      setUpstreamsInput(patch.upstreamsInput);
    if (patch.addr !== undefined) setAddr(patch.addr);
    if (patch.tlsMode !== undefined) setTlsMode(patch.tlsMode);
    if (patch.clearPreflight) {
      setPreflightResult(null);
      setPreflightError("");
    }
    if (patch.enableCompression !== undefined)
      setEnableCompression(patch.enableCompression);
    if (patch.enableProxyHeaders !== undefined)
      setEnableProxyHeaders(patch.enableProxyHeaders);
  };

  const initialSyncKey = `${open ? 1 : 0}|${defaultScenario}|${initialName ?? ""}|${initialUpstreams ?? ""}|${initialDomains ?? ""}`;
  const [prevInitialSyncKey, setPrevInitialSyncKey] = useState(initialSyncKey);
  if (initialSyncKey !== prevInitialSyncKey) {
    setPrevInitialSyncKey(initialSyncKey);
    if (open) {
      resetForm({
        name: initialName,
        upstreams: initialUpstreams,
        domains: initialDomains,
        scenario: defaultScenario,
      });
    }
  }

  const fetchContainers = async () => {
    if (loadingContainers) {
      return;
    }
    setLoadingContainers(true);
    setDockerError("");
    try {
      const { data } =
        await request.get<DockerContainersResponse>("/docker/containers");
      setDockerResponse(data);
    } catch (err) {
      setDockerError(formatError(err));
    } finally {
      setLoadingContainers(false);
    }
  };

  const handleToggleContainerPicker = () => {
    const next = !containerPickerOpen;
    setContainerPickerOpen(next);
    if (next && !dockerResponse && !loadingContainers) {
      void fetchContainers();
    }
  };

  const handleSelectContainer = (container: LocalDockerContainer) => {
    if (readOnly) {
      return;
    }
    const plan = deriveContainerExposePlan(container);
    const useDockerLabel =
      scenario === "docker" && plan.dockerLabelSelector.length > 0;
    const chosenUpstream = useDockerLabel
      ? plan.dockerLabelSelector
      : plan.upstream;
    if (!chosenUpstream) {
      return;
    }
    if (plan.name) {
      setName(plan.name);
      setNameTouched(true);
    }
    if (plan.domains) {
      setDomainsInput(plan.domains);
    }
    setUpstreamsInput(chosenUpstream);
    setCleanedUrls(false);
    setSelectedContainerId(container.id);
    if (scenario === "docker" && !useDockerLabel) {
      setScenarioChoice("proxy");
    }
  };

  const handleRunPreflight = async () => {
    if (preflightLoading) {
      return;
    }
    setPreflightLoading(true);
    setPreflightError("");
    try {
      const { data } = await request.post<CertPreflightResponse>(
        "/certificates/preflight",
        buildQuickSitePreflightPayload(domainsInput),
      );
      setPreflightResult(data);
    } catch (err) {
      setPreflightResult(null);
      setPreflightError(formatError(err));
    } finally {
      setPreflightLoading(false);
    }
  };

  const hasUnsavedChanges = useMemo(
    () =>
      isWizardFormDirty(
        {
          scenario,
          name,
          domainsInput,
          upstreamsInput,
          dirPath,
          spaFallback,
          autoIndex,
          apiPath,
          stripApiPrefix,
          authType,
          basicAuthAccounts,
          forwardAuthUrl,
          realtimeMode,
          lanAllowIps,
          path,
          serverMode,
          existingServer,
          addr,
          tlsMode,
          tlsCert,
          tlsKey,
          enableProxyHeaders,
          enableCompression,
          enableSecurityHeaders,
        },
        baseline,
        Boolean(savedInfo),
      ),
    [
      savedInfo,
      baseline,
      scenario,
      name,
      domainsInput,
      upstreamsInput,
      dirPath,
      spaFallback,
      autoIndex,
      apiPath,
      stripApiPrefix,
      authType,
      basicAuthAccounts,
      forwardAuthUrl,
      realtimeMode,
      lanAllowIps,
      path,
      serverMode,
      existingServer,
      addr,
      tlsMode,
      tlsCert,
      tlsKey,
      enableProxyHeaders,
      enableCompression,
      enableSecurityHeaders,
    ],
  );

  const handleOpenChange = (nextOpen: boolean) => {
    if (nextOpen) {
      resetForm({
        name: initialName,
        upstreams: initialUpstreams,
        domains: initialDomains,
        scenario: defaultScenario,
      });
      setOpen(true);
      return;
    }
    if (submitting) {
      return;
    }
    if (!readOnly && hasUnsavedChanges) {
      setDiscardConfirmOpen(true);
      return;
    }
    resetForm();
    setOpen(false);
  };

  const handleDomainsChange = (value: string) => {
    setDomainsInput(value);
    if (!nameTouched) {
      setName(suggestSiteName(value));
    }
  };

  const handleUpstreamsBlur = () => {
    const { items, cleaned } = normalizeUpstreamsList(upstreamsInput);
    if (cleaned) {
      setUpstreamsInput(items.join(", "));
      setCleanedUrls(true);
    }
  };

  const effectiveName = name.trim() || "<name>";
  const effectiveAddr = resolveEffectiveWizardAddr(addr, tlsMode, scenario);

  const restartUnsupportedMessages: Record<string, string> = {
    container: t("restartUnsupportedContainer"),
    foreground: t("restartUnsupportedForeground"),
    platform: t("restartUnsupportedPlatform"),
  };
  const noRestartReason = basicInfo.restart_unsupported
    ? restartUnsupportedMessages[basicInfo.restart_unsupported] ||
      restartUnsupportedMessages.foreground
    : "";

  const runRouteVerification = async (target: SavedVerificationState) => {
    setVerifyingRoute(true);
    setRouteVerifyError("");
    setRouteVerifyResult(null);
    try {
      const res = await request.post<QuickSiteRouteMatchResponse>(
        "/debug/route-match",
        {
          server: target.server || undefined,
          method: "GET",
          host: target.host || undefined,
          path: target.path || "/",
        },
      );
      setRouteVerifyResult(res.data);
    } catch (err) {
      setRouteVerifyError(formatError(err));
    } finally {
      setVerifyingRoute(false);
    }
  };

  const handleRestartNow = async () => {
    if (restartingNow || readOnly || basicInfo.restart_unsupported) {
      return;
    }
    setRestartingNow(true);
    const toastId = toast.loading(t("restartPending"));
    try {
      await restartProcess();
      clearPendingRestart();
      setRestartedNow(true);
      setSavedInfo((prev) =>
        prev ? { ...prev, restartRequired: false } : prev,
      );
      await fetchBasicInfo().catch(() => undefined);
      toast.success(t("restartSuccess"), { id: toastId });
      if (savedInfo) {
        void runRouteVerification(savedInfo);
      }
    } catch (err) {
      toast.error(t("restartFail"), {
        id: toastId,
        description: formatError(err),
      });
    } finally {
      setRestartingNow(false);
    }
  };

  const needsDirectory = scenario === "static" || scenario === "spa_api";
  const needsUpstream = scenario !== "static";

  const attachServerLabel =
    serverMode === "existing" && existingServer
      ? wizardI18n("previewAttachServer", { server: existingServer })
      : undefined;

  const previewItems = useMemo(
    () =>
      buildQuickSitePreviewItems({
        scenario,
        effectiveName,
        effectiveAddr,
        authType,
        tlsMode,
        enableCompression,
        enableSecurityHeaders,
        serverMode,
        existingServer,
        attachServerLabel,
      }),
    [
      scenario,
      authType,
      effectiveName,
      effectiveAddr,
      tlsMode,
      enableCompression,
      enableSecurityHeaders,
      serverMode,
      existingServer,
      attachServerLabel,
    ],
  );

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (readOnly) {
      return;
    }
    const trimmedName = name.trim();
    const domains = splitCommaList(domainsInput);

    if (
      !trimmedName ||
      trimmedName === "." ||
      trimmedName === ".." ||
      !/^[a-zA-Z0-9._-]+$/.test(trimmedName)
    ) {
      toast.error(wizardI18n("nameRequired"));
      return;
    }
    if (tlsMode === "acme" && domains.length === 0) {
      toast.error(wizardI18n("domainsRequiredForAcme"));
      return;
    }
    if (tlsMode === "local_ca" && domains.length === 0) {
      toast.error(wizardI18n("domainsRequiredForLocalCa"));
      return;
    }
    if (tlsMode === "custom" && (!tlsCert.trim() || !tlsKey.trim())) {
      toast.error(wizardI18n("customTlsRequired"));
      return;
    }

    const firstDomain = domains[0] || "";
    const testPath = toDiagnosticsTestPath(path);
    const resolvedListenAddr =
      serverMode === "existing" && existingServer
        ? config.servers?.[existingServer]?.addr || effectiveAddr
        : effectiveAddr;

    if (scenario === "proxy" || scenario === "local_dev") {
      const { items: upstreams, cleaned } =
        normalizeUpstreamsList(upstreamsInput);
      if (cleaned) {
        setUpstreamsInput(upstreams.join(", "));
        setCleanedUrls(true);
      }
      if (upstreams.length === 0) {
        toast.error(wizardI18n("upstreamsRequired"));
        return;
      }

      const payload = buildQuickSiteProxyPayload({
        trimmedName,
        domains,
        upstreams,
        path,
        tlsMode,
        tlsCert,
        tlsKey,
        serverMode,
        existingServer,
        effectiveAddr,
        enableProxyHeaders,
        enableCompression,
        enableSecurityHeaders,
      });

      setSubmitting(true);
      try {
        const result = await createQuickSite(payload);
        const serverCreated = Boolean(result.server_created);
        const target: SavedVerificationState = {
          server: result.server,
          location: result.location,
          upstream: result.upstream,
          host: firstDomain,
          path: testPath,
          tlsMode,
          listenAddr: resolvedListenAddr,
          restartRequired: serverCreated,
          restartItems:
            serverCreated && result.server ? [`server:${result.server}`] : [],
        };
        setRestartedNow(false);
        setSavedInfo(target);
        toast.success(wizardI18n("createSuccessTitle"), {
          description: wizardI18n("createSuccessDescription", {
            server: result.server,
            location: result.location,
            upstream: result.upstream,
          }),
        });
        void runRouteVerification(target);
      } catch (err) {
        toast.error(wizardI18n("createFailTitle"), {
          description: formatError(err),
        });
      } finally {
        setSubmitting(false);
      }
      return;
    }

    const trimmedDirPath = dirPath.trim();
    if (needsDirectory && !trimmedDirPath) {
      toast.error(wizardI18n("dirPathRequired"));
      return;
    }

    let upstreams: string[] = [];
    if (needsUpstream) {
      if (scenario === "docker") {
        upstreams = splitCommaList(upstreamsInput);
      } else {
        const normalized = normalizeUpstreamsList(upstreamsInput);
        if (normalized.cleaned) {
          setUpstreamsInput(normalized.items.join(", "));
          setCleanedUrls(true);
        }
        upstreams = normalized.items;
      }
      if (upstreams.length === 0) {
        toast.error(wizardI18n("upstreamsRequired"));
        return;
      }
    }

    const encodedBasicAuths: string[] = [];
    if (scenario === "auth_app") {
      if (authType === "basic_auth") {
        const rawLines = basicAuthAccounts
          .split(/\n+/)
          .map((line) => line.trim())
          .filter((line) => line.length > 0);
        if (rawLines.length === 0) {
          toast.error(wizardI18n("authBasicRequired"));
          return;
        }
        for (const line of rawLines) {
          const encoded = parseBasicAuthAccountLine(line);
          if (!encoded) {
            toast.error(wizardI18n("authBasicInvalid"));
            return;
          }
          encodedBasicAuths.push(encoded);
        }
      } else if (!forwardAuthUrl.trim()) {
        toast.error(wizardI18n("authForwardUrlRequired"));
        return;
      }
    }

    let allowIps: string[] = [];
    if (scenario === "lan_only") {
      allowIps = splitCommaList(lanAllowIps);
      if (allowIps.length === 0) {
        toast.error(wizardI18n("lanAllowIpsRequired"));
        return;
      }
    }

    if (
      checkQuickSiteNameCollisions(config, {
        trimmedName,
        scenario,
        tlsMode,
        serverMode,
        existingServer,
        enableCompression,
        enableSecurityHeaders,
      })
    ) {
      toast.error(wizardI18n("nameExists", { name: trimmedName }));
      return;
    }

    setSubmitting(true);
    try {
      const existingServerConfig =
        serverMode === "existing" && existingServer
          ? useConfigState.getState().data.servers?.[existingServer]
          : undefined;
      const plan = buildQuickSiteScenarioPlan({
        scenario,
        trimmedName,
        domains,
        path,
        dirPath: trimmedDirPath,
        spaFallback,
        autoIndex,
        apiPath,
        stripApiPrefix,
        upstreams,
        authType,
        encodedBasicAuths,
        forwardAuthUrl,
        realtimeMode,
        allowIps,
        tlsMode,
        tlsCert,
        tlsKey,
        serverMode,
        existingServer,
        existingServerConfig,
        effectiveAddr,
        enableProxyHeaders,
        enableCompression,
        enableSecurityHeaders,
      });

      const batchResult = await batchUpdate({
        upserts: plan.upserts,
        remark: "quick-site",
      });
      if (tlsMode !== "none") {
        await getCertificateInfos().catch(() => undefined);
      }
      const restartState = resolveBatchRestartState(
        batchResult,
        plan.createdServer,
        serverMode !== "existing" || !existingServer,
      );
      if (restartState.shouldMarkPendingRestart) {
        markPendingRestart(restartState.restartItems);
      }
      const target: SavedVerificationState = {
        server: plan.createdServer,
        location: plan.location,
        upstream: plan.upstream,
        host: firstDomain,
        path: testPath,
        tlsMode,
        listenAddr: resolvedListenAddr,
        isStatic: plan.isStatic,
        restartRequired: restartState.restartRequired,
        restartItems: restartState.restartItems,
      };
      setRestartedNow(false);
      setSavedInfo(target);
      toast.success(wizardI18n("createSuccessTitle"), {
        description: plan.isStatic
          ? wizardI18n("createStaticSuccessDescription", {
              server: plan.createdServer,
              location: plan.location,
              plugin: plan.upstream,
            })
          : wizardI18n("createSuccessDescription", {
              server: plan.createdServer,
              location: plan.location,
              upstream: plan.upstream,
            }),
      });
      void runRouteVerification(target);
    } catch (err) {
      toast.error(wizardI18n("createFailTitle"), {
        description: formatError(err),
      });
    } finally {
      setSubmitting(false);
    }
  };

  const scenarioOptions: {
    id: QuickSiteScenario;
    label: string;
    Icon: React.ComponentType<{ className?: string }>;
  }[] = [
    { id: "proxy", label: wizardI18n("scenarioProxy"), Icon: Globe },
    { id: "local_dev", label: wizardI18n("scenarioLocalDev"), Icon: Laptop },
    { id: "static", label: wizardI18n("scenarioStatic"), Icon: FolderOpen },
    { id: "spa_api", label: wizardI18n("scenarioSpaApi"), Icon: Layers },
    { id: "auth_app", label: wizardI18n("scenarioAuthApp"), Icon: Lock },
    { id: "docker", label: wizardI18n("scenarioDocker"), Icon: Container },
    { id: "ws_grpc", label: wizardI18n("scenarioWsGrpc"), Icon: Radio },
    { id: "lan_only", label: wizardI18n("scenarioLanOnly"), Icon: Shield },
  ];

  if (readOnly && !hideTrigger) {
    return null;
  }

  return (
    <>
      <Dialog open={open} onOpenChange={handleOpenChange}>
        {!hideTrigger && (
          <DialogTrigger asChild>
            <Button variant={variant} size={size} className="cursor-pointer">
              <Sparkles className="size-3.5" />
              {wizardI18n("trigger")}
            </Button>
          </DialogTrigger>
        )}
        <DialogContent className="flex max-h-[90dvh] flex-col gap-0 overflow-hidden p-0 sm:max-w-xl">
          <DialogHeader className="shrink-0 border-b border-border bg-surface-subtle px-5 py-4 pr-12 text-left sm:px-6">
            <DialogTitle>{wizardI18n("title")}</DialogTitle>
            <DialogDescription>{wizardI18n("description")}</DialogDescription>
          </DialogHeader>

          {savedInfo ? (
            <QuickSiteVerifyPanel
              savedInfo={savedInfo}
              restartedNow={restartedNow}
              restartingNow={restartingNow}
              readOnly={readOnly}
              restartUnsupported={basicInfo.restart_unsupported}
              noRestartReason={noRestartReason}
              verifyingRoute={verifyingRoute}
              routeVerifyResult={routeVerifyResult}
              routeVerifyError={routeVerifyError}
              onRestartNow={() => void handleRestartNow()}
              onRetryVerify={() => void runRouteVerification(savedInfo)}
              onOpenDiagnostics={() => {
                const diagnosticsUrl = `${DIAGNOSTICS}?server=${encodeURIComponent(savedInfo.server)}&path=${encodeURIComponent(savedInfo.path)}&host=${encodeURIComponent(savedInfo.host)}&autorun=1`;
                setOpen(false);
                navigate(diagnosticsUrl);
              }}
              onCreateAnother={() => resetForm()}
              onDone={() => {
                resetForm();
                setOpen(false);
              }}
            />
          ) : (
            <form
              onSubmit={handleSubmit}
              className="flex min-h-0 flex-1 flex-col overflow-hidden"
            >
              <div className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain px-5 py-4 sm:px-6">
                <div className="space-y-1.5">
                  <Label>{wizardI18n("scenarioLabel")}</Label>
                  <div className="grid grid-cols-2 gap-1.5 rounded-lg border border-border bg-muted/75 p-1.5 sm:grid-cols-3 dark:bg-input-surface">
                    {scenarioOptions.map(({ id, label, Icon }) => {
                      const active = scenario === id;
                      return (
                        <button
                          key={id}
                          type="button"
                          title={label}
                          aria-pressed={active}
                          onClick={() => handleSelectScenario(id)}
                          className={cn(
                            "flex min-w-0 cursor-pointer items-center gap-2 rounded-md px-2.5 py-2 text-left text-xs font-medium transition-[background-color,color,transform] duration-150 ease-out active:scale-[0.98]",
                            active
                              ? "bg-card text-foreground shadow-2xs dark:bg-surface-subtle"
                              : "text-muted-foreground hover:text-foreground",
                          )}
                        >
                          <Icon className="size-3.5 shrink-0" />
                          <span
                            className="min-w-0 leading-snug break-words"
                            title={label}
                          >
                            {label}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label htmlFor="qs-domains">
                      {wizardI18n("domainsLabel")}
                    </Label>
                    <Input
                      id="qs-domains"
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      className="machine"
                      value={domainsInput}
                      onChange={(e) => handleDomainsChange(e.target.value)}
                      placeholder={
                        scenario === "local_dev"
                          ? "app.localhost"
                          : wizardI18n("domainsPlaceholder")
                      }
                    />
                    {scenario === "local_dev" && (
                      <p className="text-[11px] leading-relaxed text-muted-foreground">
                        {wizardI18n("localDevDomainsHint")}
                      </p>
                    )}
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="qs-name">{wizardI18n("nameLabel")}</Label>
                    <Input
                      id="qs-name"
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      className="machine"
                      value={name}
                      onChange={(e) => {
                        setNameTouched(true);
                        setName(e.target.value);
                      }}
                      placeholder={wizardI18n("namePlaceholder")}
                      required
                    />
                  </div>
                </div>

                {needsDirectory && (
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div className="space-y-1.5 sm:col-span-2">
                      <Label htmlFor="qs-dir-path">
                        {wizardI18n("dirPathLabel")}
                      </Label>
                      <Input
                        id="qs-dir-path"
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        className="machine"
                        value={dirPath}
                        onChange={(e) => setDirPath(e.target.value)}
                        placeholder={wizardI18n("dirPathPlaceholder")}
                        required
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="qs-path">{wizardI18n("pathLabel")}</Label>
                      <Input
                        id="qs-path"
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        className="machine"
                        value={path}
                        onChange={(e) => setPath(e.target.value)}
                        placeholder="/"
                      />
                    </div>
                  </div>
                )}

                {needsUpstream && (
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div className="space-y-1.5 sm:col-span-2">
                      <Label htmlFor="qs-upstreams">
                        {scenario === "docker"
                          ? wizardI18n("dockerAddrsLabel")
                          : scenario === "spa_api"
                            ? wizardI18n("apiUpstreamsLabel")
                            : wizardI18n("upstreamsLabel")}
                      </Label>
                      <Input
                        id="qs-upstreams"
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        className="machine"
                        value={upstreamsInput}
                        onChange={(e) => {
                          setUpstreamsInput(e.target.value);
                          if (cleanedUrls) {
                            setCleanedUrls(false);
                          }
                        }}
                        onBlur={
                          scenario === "docker"
                            ? undefined
                            : handleUpstreamsBlur
                        }
                        placeholder={
                          scenario === "docker"
                            ? wizardI18n("dockerAddrsPlaceholder")
                            : wizardI18n("upstreamsPlaceholder")
                        }
                        required
                      />
                      {cleanedUrls && (
                        <p className="text-[11.5px] text-primary">
                          {wizardI18n("cleanedUrlsNotice")}
                        </p>
                      )}
                      {scenario === "local_dev" && (
                        <div className="space-y-1 pt-0.5">
                          <span className="text-[11px] text-muted-foreground">
                            {wizardI18n("localDevPortPresetsLabel")}
                          </span>
                          <div className="flex flex-wrap gap-1.5">
                            {LOCAL_DEV_UPSTREAM_PRESETS.map((preset) => {
                              const active =
                                upstreamsInput.trim() === preset.value;
                              return (
                                <button
                                  key={preset.value}
                                  type="button"
                                  onClick={() => {
                                    setUpstreamsInput(preset.value);
                                    setCleanedUrls(false);
                                  }}
                                  className={cn(
                                    "machine cursor-pointer rounded border px-2 py-0.5 text-[11px] transition-colors",
                                    active
                                      ? "border-primary/50 bg-primary/10 text-foreground"
                                      : "border-border bg-surface-subtle text-muted-foreground hover:border-primary/45 hover:text-foreground",
                                  )}
                                >
                                  {preset.label}
                                </button>
                              );
                            })}
                          </div>
                        </div>
                      )}
                    </div>
                    <div className="space-y-1.5">
                      <Label
                        htmlFor={
                          scenario === "spa_api" ? "qs-api-path" : "qs-path"
                        }
                      >
                        {scenario === "spa_api"
                          ? wizardI18n("apiPathLabel")
                          : wizardI18n("pathLabel")}
                      </Label>
                      <Input
                        id={scenario === "spa_api" ? "qs-api-path" : "qs-path"}
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        className="machine"
                        value={scenario === "spa_api" ? apiPath : path}
                        onChange={(e) => {
                          if (scenario === "spa_api") {
                            setApiPath(e.target.value);
                          } else {
                            setPath(e.target.value);
                          }
                        }}
                        placeholder={scenario === "spa_api" ? "/api/" : "/"}
                      />
                    </div>
                  </div>
                )}

                {(scenario === "proxy" || scenario === "docker") && (
                  <DockerContainerPicker
                    scenario={scenario}
                    readOnly={readOnly}
                    open={containerPickerOpen}
                    loading={loadingContainers}
                    dockerResponse={dockerResponse}
                    dockerError={dockerError}
                    selectedContainerId={selectedContainerId}
                    onToggle={handleToggleContainerPicker}
                    onRefresh={() => void fetchContainers()}
                    onSelect={handleSelectContainer}
                  />
                )}

                {scenario === "auth_app" && (
                  <div className="space-y-3 rounded-md border border-border bg-surface-subtle/50 p-3">
                    <div className="space-y-1.5">
                      <Label htmlFor="qs-auth-mode">
                        {wizardI18n("authModeLabel")}
                      </Label>
                      <Select
                        value={authType}
                        onValueChange={(v) =>
                          setAuthType(v as "basic_auth" | "forward_auth")
                        }
                      >
                        <SelectTrigger id="qs-auth-mode" className="w-full">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="basic_auth">
                            {wizardI18n("authModeBasic")}
                          </SelectItem>
                          <SelectItem value="forward_auth">
                            {wizardI18n("authModeForward")}
                          </SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    {authType === "basic_auth" ? (
                      <div className="space-y-1.5">
                        <Label htmlFor="qs-basic-auth">
                          {wizardI18n("authBasicLabel")}
                        </Label>
                        <Textarea
                          id="qs-basic-auth"
                          rows={2}
                          autoCapitalize="none"
                          autoCorrect="off"
                          spellCheck={false}
                          className="machine text-base sm:text-xs"
                          value={basicAuthAccounts}
                          onChange={(e) => setBasicAuthAccounts(e.target.value)}
                          placeholder={"alice:s3cret\nbob:p4ssw0rd"}
                        />
                      </div>
                    ) : (
                      <div className="space-y-1.5">
                        <Label htmlFor="qs-forward-auth">
                          {wizardI18n("authForwardUrlLabel")}
                        </Label>
                        <Input
                          id="qs-forward-auth"
                          autoCapitalize="none"
                          autoCorrect="off"
                          spellCheck={false}
                          className="machine"
                          value={forwardAuthUrl}
                          onChange={(e) => setForwardAuthUrl(e.target.value)}
                          placeholder="http://127.0.0.1:4180/oauth2/auth"
                        />
                      </div>
                    )}
                  </div>
                )}

                {scenario === "ws_grpc" && (
                  <div className="space-y-1.5 rounded-md border border-border bg-surface-subtle/50 p-3">
                    <Label htmlFor="qs-realtime-mode">
                      {wizardI18n("wsGrpcModeLabel")}
                    </Label>
                    <Select
                      value={realtimeMode}
                      onValueChange={(v) =>
                        setRealtimeMode(v as "websocket" | "grpc_web")
                      }
                    >
                      <SelectTrigger id="qs-realtime-mode" className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="websocket">
                          {wizardI18n("wsModeOption")}
                        </SelectItem>
                        <SelectItem value="grpc_web">
                          {wizardI18n("grpcWebModeOption")}
                        </SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                )}

                {scenario === "lan_only" && (
                  <div className="space-y-1.5">
                    <Label htmlFor="qs-lan-ips">
                      {wizardI18n("lanAllowIpsLabel")}
                    </Label>
                    <Textarea
                      id="qs-lan-ips"
                      rows={2}
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      className="machine text-base sm:text-xs"
                      value={lanAllowIps}
                      onChange={(e) => setLanAllowIps(e.target.value)}
                      placeholder="127.0.0.1, ::1, 10.0.0.0/8, 192.168.0.0/16"
                    />
                  </div>
                )}

                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label htmlFor="qs-tls-mode">
                      {wizardI18n("tlsModeLabel")}
                    </Label>
                    <Select
                      value={tlsMode}
                      onValueChange={(v) => {
                        const nextMode = v as QuickSiteTlsMode;
                        setTlsMode(nextMode);
                        if (nextMode !== "acme") {
                          setPreflightResult(null);
                          setPreflightError("");
                        }
                      }}
                    >
                      <SelectTrigger id="qs-tls-mode" className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="none">
                          {wizardI18n("tlsModeNone")}
                        </SelectItem>
                        <SelectItem value="acme">
                          {wizardI18n("tlsModeAcme")}
                        </SelectItem>
                        <SelectItem value="local_ca">
                          {wizardI18n("tlsModeLocalCa")}
                        </SelectItem>
                        <SelectItem value="custom">
                          {wizardI18n("tlsModeCustom")}
                        </SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  {existingServers.length > 0 ? (
                    <div className="space-y-1.5">
                      <Label htmlFor="qs-server-target">
                        {wizardI18n("serverTargetLabel")}
                      </Label>
                      <Select
                        value={serverMode}
                        onValueChange={(v) => {
                          const next = v as "new" | "existing";
                          setServerMode(next);
                          if (next === "existing" && !existingServer) {
                            setExistingServer(existingServers[0]);
                          }
                        }}
                      >
                        <SelectTrigger id="qs-server-target" className="w-full">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="new">
                            {wizardI18n("serverTargetNew")}
                          </SelectItem>
                          <SelectItem value="existing">
                            {wizardI18n("serverTargetExisting")}
                          </SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  ) : (
                    <div className="space-y-1.5">
                      <Label htmlFor="qs-addr">{wizardI18n("addrLabel")}</Label>
                      <Input
                        id="qs-addr"
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        className="machine"
                        value={addr}
                        onChange={(e) => setAddr(e.target.value)}
                        placeholder={effectiveAddr}
                      />
                      {scenario === "local_dev" && (
                        <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                          {LOCAL_DEV_LISTEN_ADDR_PRESETS.map((presetAddr) => (
                            <button
                              key={presetAddr}
                              type="button"
                              onClick={() => setAddr(presetAddr)}
                              className={cn(
                                "machine cursor-pointer rounded border px-2 py-0.5 text-[11px] transition-colors",
                                addr.trim() === presetAddr
                                  ? "border-primary/50 bg-primary/10 text-foreground"
                                  : "border-border bg-surface-subtle text-muted-foreground hover:border-primary/45 hover:text-foreground",
                              )}
                            >
                              {presetAddr}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {existingServers.length > 0 && (
                  <div className="space-y-1.5">
                    {serverMode === "existing" ? (
                      <>
                        <Label htmlFor="qs-existing-server">
                          {wizardI18n("existingServerLabel")}
                        </Label>
                        <Select
                          value={existingServer}
                          onValueChange={setExistingServer}
                        >
                          <SelectTrigger
                            id="qs-existing-server"
                            className="w-full"
                          >
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            {existingServers.map((srv) => (
                              <SelectItem key={srv} value={srv}>
                                {srv} ({config.servers?.[srv]?.addr || ""})
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </>
                    ) : (
                      <>
                        <Label htmlFor="qs-addr">
                          {wizardI18n("addrLabel")}
                        </Label>
                        <Input
                          id="qs-addr"
                          autoCapitalize="none"
                          autoCorrect="off"
                          spellCheck={false}
                          className="machine"
                          value={addr}
                          onChange={(e) => setAddr(e.target.value)}
                          placeholder={effectiveAddr}
                        />
                        {scenario === "local_dev" && (
                          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                            <span className="text-[11px] text-muted-foreground">
                              {wizardI18n("localDevListenPresetsLabel")}:
                            </span>
                            {LOCAL_DEV_LISTEN_ADDR_PRESETS.map((presetAddr) => (
                              <button
                                key={presetAddr}
                                type="button"
                                onClick={() => setAddr(presetAddr)}
                                className={cn(
                                  "machine cursor-pointer rounded border px-2 py-0.5 text-[11px] transition-colors",
                                  addr.trim() === presetAddr
                                    ? "border-primary/50 bg-primary/10 text-foreground"
                                    : "border-border bg-surface-subtle text-muted-foreground hover:border-primary/45 hover:text-foreground",
                                )}
                              >
                                {presetAddr}
                                {presetAddr.endsWith(":8443")
                                  ? ` (${wizardI18n("localDevListenNonRoot")})`
                                  : ""}
                              </button>
                            ))}
                          </div>
                        )}
                      </>
                    )}
                  </div>
                )}

                {tlsMode === "acme" && (
                  <CertPreflightPanel
                    compact
                    result={preflightResult}
                    error={preflightError}
                    loading={preflightLoading}
                    onRunCheck={() => void handleRunPreflight()}
                    recommendLocalCaDetail={wizardI18n("preflightLocalCaHint")}
                    recommendLocalCaActions={
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Button
                          type="button"
                          size="sm"
                          className="h-7 cursor-pointer text-xs"
                          onClick={() => {
                            setTlsMode("local_ca");
                            setPreflightResult(null);
                            setPreflightError("");
                          }}
                        >
                          {wizardI18n("preflightSwitchToLocalCa")}
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          className="h-7 cursor-pointer text-xs"
                          onClick={() => {
                            setTlsMode("none");
                            setPreflightResult(null);
                            setPreflightError("");
                          }}
                        >
                          {wizardI18n("preflightSwitchHttp")}
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="secondary"
                          className="h-7 cursor-pointer text-xs"
                          onClick={() => {
                            setOpen(false);
                            navigate(`${CERTIFICATES}?name=*`);
                          }}
                        >
                          {wizardI18n("preflightOpenCertificates")}
                        </Button>
                      </div>
                    }
                  />
                )}

                {tlsMode === "custom" && (
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="space-y-1.5">
                      <Label htmlFor="qs-cert">
                        {wizardI18n("tlsCertLabel")}
                      </Label>
                      <Textarea
                        id="qs-cert"
                        rows={3}
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        className="machine"
                        value={tlsCert}
                        onChange={(e) => setTlsCert(e.target.value)}
                        placeholder={wizardI18n("tlsCertPlaceholder")}
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="qs-key">
                        {wizardI18n("tlsKeyLabel")}
                      </Label>
                      <Textarea
                        id="qs-key"
                        rows={3}
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        className="machine"
                        value={tlsKey}
                        onChange={(e) => setTlsKey(e.target.value)}
                        placeholder={wizardI18n("tlsKeyPlaceholder")}
                      />
                    </div>
                  </div>
                )}

                <Separator />

                <div className="space-y-2.5">
                  {needsUpstream && (
                    <div className="flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <Label
                          htmlFor="qs-proxy-headers"
                          className="cursor-pointer text-sm font-medium"
                        >
                          {wizardI18n("reverseProxyHeadersLabel")}
                        </Label>
                        <p className="text-xs text-muted-foreground">
                          {wizardI18n("reverseProxyHeadersHint")}
                        </p>
                      </div>
                      <Switch
                        id="qs-proxy-headers"
                        className="shrink-0"
                        checked={enableProxyHeaders}
                        onCheckedChange={setEnableProxyHeaders}
                      />
                    </div>
                  )}

                  {scenario === "spa_api" && (
                    <div className="flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <Label
                          htmlFor="qs-strip-api-prefix"
                          className="cursor-pointer text-sm font-medium"
                        >
                          {wizardI18n("stripApiPrefixLabel")}
                        </Label>
                        <p className="text-xs text-muted-foreground">
                          {wizardI18n("stripApiPrefixHint")}
                        </p>
                      </div>
                      <Switch
                        id="qs-strip-api-prefix"
                        className="shrink-0"
                        checked={stripApiPrefix}
                        onCheckedChange={setStripApiPrefix}
                      />
                    </div>
                  )}

                  {needsDirectory && (
                    <>
                      <div className="flex items-center justify-between gap-3">
                        <div className="min-w-0">
                          <Label
                            htmlFor="qs-spa-fallback"
                            className="cursor-pointer text-sm font-medium"
                          >
                            {wizardI18n("spaFallbackLabel")}
                          </Label>
                          <p className="text-xs text-muted-foreground">
                            {wizardI18n("spaFallbackHint")}
                          </p>
                        </div>
                        <Switch
                          id="qs-spa-fallback"
                          className="shrink-0"
                          checked={spaFallback}
                          onCheckedChange={setSpaFallback}
                        />
                      </div>
                      <div className="flex items-center justify-between gap-3">
                        <div className="min-w-0">
                          <Label
                            htmlFor="qs-auto-index"
                            className="cursor-pointer text-sm font-medium"
                          >
                            {wizardI18n("autoIndexLabel")}
                          </Label>
                          <p className="text-xs text-muted-foreground">
                            {wizardI18n("autoIndexHint")}
                          </p>
                        </div>
                        <Switch
                          id="qs-auto-index"
                          className="shrink-0"
                          checked={autoIndex}
                          onCheckedChange={setAutoIndex}
                        />
                      </div>
                    </>
                  )}

                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <Label
                        htmlFor="qs-compression"
                        className="cursor-pointer text-sm font-medium"
                      >
                        {wizardI18n("compressionLabel")}
                      </Label>
                      <p className="text-xs text-muted-foreground">
                        {wizardI18n("compressionHint")}
                      </p>
                      {scenario === "local_dev" && (
                        <p className="mt-0.5 text-[11px] text-primary">
                          {wizardI18n("localDevCompressionNote")}
                        </p>
                      )}
                    </div>
                    <Switch
                      id="qs-compression"
                      className="shrink-0"
                      checked={enableCompression}
                      onCheckedChange={setEnableCompression}
                    />
                  </div>

                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <Label
                        htmlFor="qs-security-headers"
                        className="cursor-pointer text-sm font-medium"
                      >
                        {wizardI18n("securityHeadersLabel")}
                      </Label>
                      <p className="text-xs text-muted-foreground">
                        {wizardI18n("securityHeadersHint")}
                      </p>
                    </div>
                    <Switch
                      id="qs-security-headers"
                      className="shrink-0"
                      checked={enableSecurityHeaders}
                      onCheckedChange={setEnableSecurityHeaders}
                    />
                  </div>
                </div>

                <div className="rounded-md border border-border bg-muted/40 px-3 py-2.5">
                  <p className="mb-1.5 text-xs font-medium text-muted-foreground">
                    {wizardI18n("previewTitle")}
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {previewItems.map((item) => (
                      <span
                        key={item}
                        className="machine max-w-full break-all rounded border border-border bg-card px-2 py-0.5 text-[11.5px] text-secondary-foreground"
                      >
                        {item}
                      </span>
                    ))}
                  </div>
                </div>
              </div>

              <DialogFooter className="shrink-0 border-t border-border bg-surface-subtle px-5 py-3.5 sm:px-6">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => handleOpenChange(false)}
                  disabled={submitting}
                >
                  {commonI18n("cancel")}
                </Button>
                <Button type="submit" disabled={submitting || readOnly}>
                  {submitting && (
                    <LoaderCircle className="size-4 animate-spin" />
                  )}
                  {wizardI18n("submit")}
                </Button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>
      <AlertDialog
        open={discardConfirmOpen}
        onOpenChange={setDiscardConfirmOpen}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("discardChangesTitle", {
                defaultValue: "Discard unsaved changes?",
              })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("discardChangesDesc", {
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
                setDiscardConfirmOpen(false);
                resetForm();
                setOpen(false);
              }}
            >
              {commonI18n("confirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
