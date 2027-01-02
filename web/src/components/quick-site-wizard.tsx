import React, { useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Container,
  FolderOpen,
  Globe,
  Laptop,
  Layers,
  LoaderCircle,
  Lock,
  Play,
  PowerOff,
  Radio,
  RefreshCw,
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
import { LocalCaTrustCard } from "@/components/local-ca-trust-card";
import {
  buildQuickSitePreflightPayload,
  type CertPreflightResponse,
} from "@/helpers/cert-preflight";
import {
  buildLocalDevPreviewUrl,
  LOCAL_DEV_LISTEN_ADDR_PRESETS,
  LOCAL_DEV_UPSTREAM_PRESETS,
} from "@/helpers/local-ca";
import {
  encodeBasicAuthCredential,
  normalizeUpstreamAddressInput,
} from "@/helpers/config-relations";
import {
  deriveContainerExposePlan,
  formatDockerPorts,
  isContainerExposed,
  type DockerContainersResponse,
  type LocalDockerContainer,
} from "@/helpers/docker";
import request from "@/helpers/request";
import useBasicState from "@/states/basic";
import useConfigState, {
  type BatchUpsertOp,
  type ConfigDiffResult,
  type QuickSitePayload,
  type Server,
} from "@/states/config";
import { decodeBase64Utf8, formatError } from "@/helpers/util";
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
import { Badge } from "@/components/ui/badge";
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

export type QuickSiteScenario =
  | "proxy"
  | "static"
  | "spa_api"
  | "auth_app"
  | "docker"
  | "ws_grpc"
  | "lan_only"
  | "local_dev";

interface MatchedRouteDetail {
  name: string;
  weight: number;
  upstream: string;
  fallback_upstream: string;
  plugins: string[];
  rewritten_uri?: string | null;
}

interface RouteMatchResponse {
  server: string;
  normalized_path: string;
  matched: MatchedRouteDetail | null;
}

interface SavedVerificationState {
  server: string;
  location: string;
  upstream: string;
  host: string;
  path: string;
  tlsMode: "none" | "acme" | "local_ca" | "custom";
  listenAddr: string;
  isStatic?: boolean;
  restartRequired: boolean;
  restartItems: string[];
}

interface WizardFormBaseline {
  scenario: QuickSiteScenario;
  name: string;
  domainsInput: string;
  upstreamsInput: string;
  dirPath: string;
  spaFallback: boolean;
  autoIndex: boolean;
  apiPath: string;
  stripApiPrefix: boolean;
  authType: "basic_auth" | "forward_auth";
  basicAuthAccounts: string;
  forwardAuthUrl: string;
  realtimeMode: "websocket" | "grpc_web";
  lanAllowIps: string;
  path: string;
  serverMode: "new" | "existing";
  existingServer: string;
  addr: string;
  tlsMode: "none" | "acme" | "local_ca" | "custom";
  tlsCert: string;
  tlsKey: string;
  enableProxyHeaders: boolean;
  enableCompression: boolean;
  enableSecurityHeaders: boolean;
}

const DEFAULT_LAN_ALLOW_IPS =
  "127.0.0.1, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16";

function buildWizardBaseline(overrides?: {
  name?: string;
  upstreams?: string;
  domains?: string;
  scenario?: QuickSiteScenario;
  defaultScenario?: QuickSiteScenario;
  existingServers?: string[];
}): WizardFormBaseline {
  const effectiveScenario =
    overrides?.scenario ?? overrides?.defaultScenario ?? "proxy";
  const isLocalDev = effectiveScenario === "local_dev";
  return {
    scenario: effectiveScenario,
    name: overrides?.name ?? (isLocalDev ? "app" : ""),
    domainsInput: overrides?.domains ?? (isLocalDev ? "app.localhost" : ""),
    upstreamsInput:
      overrides?.upstreams ?? (isLocalDev ? "127.0.0.1:5173" : ""),
    dirPath: "",
    spaFallback: true,
    autoIndex: false,
    apiPath: "/api/",
    stripApiPrefix: false,
    authType: "basic_auth",
    basicAuthAccounts: "",
    forwardAuthUrl: "",
    realtimeMode: "websocket",
    lanAllowIps: DEFAULT_LAN_ALLOW_IPS,
    path: "/",
    serverMode: "new",
    existingServer: overrides?.existingServers?.[0] || "",
    addr: isLocalDev ? "127.0.0.1:8443" : "",
    tlsMode: isLocalDev ? "local_ca" : "none",
    tlsCert: "",
    tlsKey: "",
    enableProxyHeaders: true,
    enableCompression: !isLocalDev,
    enableSecurityHeaders: true,
  };
}

function splitCommaList(value: string): string[] {
  return value
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function suggestSiteName(domainsInput: string): string {
  const first = splitCommaList(domainsInput)[0] || "";
  if (!first) {
    return "";
  }
  const stripped = first.replace(/^\*\./, "").replace(/^www\./i, "");
  const firstLabel = stripped.split(".")[0] || stripped;
  return firstLabel
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

function normalizeUpstreamsList(raw: string): {
  items: string[];
  cleaned: boolean;
} {
  let cleaned = false;
  const items = splitCommaList(raw)
    .map((entry) => {
      const result = normalizeUpstreamAddressInput(entry);
      if (result.cleanedScheme) {
        cleaned = true;
      }
      return result.addr;
    })
    .filter((entry) => entry.length > 0);
  return { items, cleaned };
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function parseBasicAuthAccountLine(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  if (trimmed.includes(":")) {
    return encodeBasicAuthCredential(trimmed);
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed) || trimmed.length % 4 !== 0) {
    return null;
  }
  try {
    const decoded = decodeBase64Utf8(trimmed);
    return encodeBasicAuthCredential(decoded) ? trimmed : null;
  } catch {
    return null;
  }
}

function toDiagnosticsTestPath(rawPath: string): string {
  const trimmed = rawPath.trim() || "/";
  if (trimmed.startsWith("=")) {
    return trimmed.slice(1).trim() || "/";
  }
  if (trimmed.startsWith("~")) {
    return "/";
  }
  return trimmed;
}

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
  const sitesI18n = useI18n("sites");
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
  const [lanAllowIps, setLanAllowIps] = useState(
    "127.0.0.1, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16",
  );

  const [path, setPath] = useState("/");
  const [serverMode, setServerMode] = useState<"new" | "existing">("new");
  const [existingServer, setExistingServer] = useState("");
  const [addr, setAddr] = useState("");
  const [tlsMode, setTlsMode] = useState<
    "none" | "acme" | "local_ca" | "custom"
  >("none");
  const [tlsCert, setTlsCert] = useState("");
  const [tlsKey, setTlsKey] = useState("");
  const [enableProxyHeaders, setEnableProxyHeaders] = useState(true);
  const [enableCompression, setEnableCompression] = useState(true);
  const [enableSecurityHeaders, setEnableSecurityHeaders] = useState(true);

  // Post-save route verification state
  const [savedInfo, setSavedInfo] = useState<SavedVerificationState | null>(
    null,
  );
  const [restartingNow, setRestartingNow] = useState(false);
  const [restartedNow, setRestartedNow] = useState(false);
  const [verifyingRoute, setVerifyingRoute] = useState(false);
  const [routeVerifyResult, setRouteVerifyResult] =
    useState<RouteMatchResponse | null>(null);
  const [routeVerifyError, setRouteVerifyError] = useState("");

  // Inline running Docker container picker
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
    const prevId = scenario;
    setScenarioChoice(nextId);
    if (nextId === "local_dev") {
      if (!domainsInput.trim()) {
        setDomainsInput("app.localhost");
        if (!nameTouched && !name.trim()) {
          setName("app");
        }
      }
      if (!upstreamsInput.trim()) {
        setUpstreamsInput("127.0.0.1:5173");
      }
      if (
        !addr.trim() ||
        addr.trim() === "0.0.0.0:80" ||
        addr.trim() === "0.0.0.0:443"
      ) {
        setAddr("127.0.0.1:8443");
      }
      setTlsMode("local_ca");
      setPreflightResult(null);
      setPreflightError("");
      setEnableCompression(false);
      setEnableProxyHeaders(true);
    } else if (prevId === "local_dev") {
      const domainUntouched = domainsInput.trim() === "app.localhost";
      if (domainUntouched) {
        setDomainsInput(initialDomains ?? "");
      }
      if (
        !nameTouched &&
        name.trim() === "app" &&
        (domainUntouched || !domainsInput.trim())
      ) {
        setName(initialName ?? "");
      }
      if (upstreamsInput.trim() === "127.0.0.1:5173") {
        setUpstreamsInput(initialUpstreams ?? "");
      }
      if (addr.trim() === "127.0.0.1:8443") {
        setAddr("");
      }
      if (tlsMode === "local_ca") {
        setTlsMode("none");
        setPreflightResult(null);
        setPreflightError("");
      }
      setEnableCompression(true);
    }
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

  const hasUnsavedChanges = useMemo(() => {
    if (savedInfo) {
      return false;
    }
    return (
      scenario !== baseline.scenario ||
      name !== baseline.name ||
      domainsInput !== baseline.domainsInput ||
      upstreamsInput !== baseline.upstreamsInput ||
      dirPath !== baseline.dirPath ||
      spaFallback !== baseline.spaFallback ||
      autoIndex !== baseline.autoIndex ||
      apiPath !== baseline.apiPath ||
      stripApiPrefix !== baseline.stripApiPrefix ||
      authType !== baseline.authType ||
      basicAuthAccounts !== baseline.basicAuthAccounts ||
      forwardAuthUrl !== baseline.forwardAuthUrl ||
      realtimeMode !== baseline.realtimeMode ||
      lanAllowIps !== baseline.lanAllowIps ||
      path !== baseline.path ||
      serverMode !== baseline.serverMode ||
      (serverMode === "existing" &&
        existingServer !== baseline.existingServer) ||
      addr !== baseline.addr ||
      tlsMode !== baseline.tlsMode ||
      tlsCert !== baseline.tlsCert ||
      tlsKey !== baseline.tlsKey ||
      enableProxyHeaders !== baseline.enableProxyHeaders ||
      enableCompression !== baseline.enableCompression ||
      enableSecurityHeaders !== baseline.enableSecurityHeaders
    );
  }, [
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
  ]);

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
  const effectiveAddr =
    addr.trim() ||
    (tlsMode === "none"
      ? "0.0.0.0:80"
      : scenario === "local_dev"
        ? "127.0.0.1:8443"
        : "0.0.0.0:443");

  const restartUnsupportedMessages: Record<string, string> = {
    container: t("restartUnsupportedContainer"),
    foreground: t("restartUnsupportedForeground"),
    platform: t("restartUnsupportedPlatform"),
  };
  const noRestartReason = basicInfo.restart_unsupported
    ? restartUnsupportedMessages[basicInfo.restart_unsupported] ||
      restartUnsupportedMessages.foreground
    : "";

  const resolveBatchRestartState = (
    batchResult: ConfigDiffResult,
    createdServer: string,
    isNewServer: boolean,
  ): { restartRequired: boolean; restartItems: string[] } => {
    const items = (batchResult.left_for_restart || [])
      .map((item) => item.trim())
      .filter(Boolean);
    const fallbackItems =
      items.length > 0
        ? items
        : isNewServer && createdServer
          ? [`server:${createdServer}`]
          : [];
    const restartRequired =
      Boolean(batchResult.restart_required) ||
      fallbackItems.length > 0 ||
      isNewServer;
    if (
      restartRequired &&
      !batchResult.restart_required &&
      (batchResult.left_for_restart?.length ?? 0) === 0
    ) {
      markPendingRestart(fallbackItems);
    }
    return {
      restartRequired,
      restartItems: fallbackItems,
    };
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

  const previewItems = useMemo(() => {
    const items: string[] = [];
    if (scenario === "static") {
      items.push(`Plugin: ${effectiveName}-static`);
      items.push(`Location: ${effectiveName}`);
    } else if (scenario === "spa_api") {
      items.push(`Plugin: ${effectiveName}-static`);
      items.push(`Location: ${effectiveName} (SPA)`);
      items.push(`Upstream: ${effectiveName}-api`);
      items.push(`Location: ${effectiveName}-api`);
    } else {
      items.push(`Upstream: ${effectiveName}`);
      items.push(`Location: ${effectiveName}`);
    }
    if (scenario === "auth_app") {
      items.push(`Plugin: ${effectiveName}-auth (${authType})`);
    }
    if (scenario === "lan_only") {
      items.push(`Plugin: ${effectiveName}-lan-allow (ip_restriction)`);
    }
    if (tlsMode === "local_ca") {
      items.push(`Certificate: ${effectiveName} (Local CA)`);
    } else if (tlsMode !== "none") {
      items.push(`Certificate: ${effectiveName}`);
    }
    if (enableCompression) {
      items.push(`Plugin: ${effectiveName}-compression`);
    }
    if (enableSecurityHeaders) {
      items.push(`Plugin: ${effectiveName}-security-headers`);
    }
    if (serverMode === "existing" && existingServer) {
      items.push(wizardI18n("previewAttachServer", { server: existingServer }));
    } else {
      items.push(`Server: ${effectiveName} (${effectiveAddr})`);
    }
    return items;
  }, [
    scenario,
    authType,
    effectiveName,
    effectiveAddr,
    tlsMode,
    enableCompression,
    enableSecurityHeaders,
    serverMode,
    existingServer,
    wizardI18n,
  ]);

  const runRouteVerification = async (target: SavedVerificationState) => {
    setVerifyingRoute(true);
    setRouteVerifyError("");
    setRouteVerifyResult(null);
    try {
      const res = await request.post<RouteMatchResponse>("/debug/route-match", {
        server: target.server || undefined,
        method: "GET",
        host: target.host || undefined,
        path: target.path || "/",
      });
      setRouteVerifyResult(res.data);
    } catch (err) {
      setRouteVerifyError(formatError(err));
    } finally {
      setVerifyingRoute(false);
    }
  };

  const buildTlsAndServerUpserts = (params: {
    trimmedName: string;
    domains: string[];
    locationsToMount: string[];
  }): { upserts: BatchUpsertOp[]; createdServer: string } => {
    const ops: BatchUpsertOp[] = [];
    const hasTls = tlsMode !== "none";
    if (tlsMode === "acme") {
      ops.push({
        category: "certificate",
        name: params.trimmedName,
        config: {
          domains: params.domains.join(","),
          acme: "lets_encrypt",
        },
      });
    } else if (tlsMode === "local_ca") {
      ops.push({
        category: "certificate",
        name: params.trimmedName,
        config: {
          domains: params.domains.join(","),
          local_ca: true,
        },
      });
    } else if (tlsMode === "custom") {
      ops.push({
        category: "certificate",
        name: params.trimmedName,
        config: {
          ...(params.domains.length > 0
            ? { domains: params.domains.join(",") }
            : {}),
          tls_cert: tlsCert.trim(),
          tls_key: tlsKey.trim(),
        },
      });
    }

    let createdServer = params.trimmedName;
    if (serverMode === "existing" && existingServer) {
      createdServer = existingServer;
      const existingSrv = (useConfigState.getState().data.servers?.[
        existingServer
      ] || {}) as Partial<Server>;
      ops.push({
        category: "server",
        name: existingServer,
        config: {
          ...existingSrv,
          locations: Array.from(
            new Set([
              ...(existingSrv.locations || []),
              ...params.locationsToMount,
            ]),
          ),
          ...(hasTls && existingSrv.global_certificates === undefined
            ? { global_certificates: true }
            : {}),
          ...(hasTls && existingSrv.enabled_h2 === undefined
            ? { enabled_h2: true }
            : {}),
        },
      });
    } else {
      ops.push({
        category: "server",
        name: params.trimmedName,
        config: {
          addr: effectiveAddr,
          access_log: "combined",
          locations: params.locationsToMount,
          ...(hasTls ? { global_certificates: true, enabled_h2: true } : {}),
        },
      });
    }
    return { upserts: ops, createdServer };
  };

  const buildCommonPluginUpserts = (
    trimmedName: string,
  ): { upserts: BatchUpsertOp[]; pluginNames: string[] } => {
    const ops: BatchUpsertOp[] = [];
    const pluginNames: string[] = [];
    if (enableCompression) {
      const compressionName = `${trimmedName}-compression`;
      ops.push({
        category: "plugin",
        name: compressionName,
        config: {
          category: "compression",
          gzip_level: 6,
          br_level: 6,
          zstd_level: 3,
        },
      });
      pluginNames.push(compressionName);
    }
    if (enableSecurityHeaders) {
      const headersName = `${trimmedName}-security-headers`;
      ops.push({
        category: "plugin",
        name: headersName,
        config: {
          category: "response_headers",
          preset: "security",
        },
      });
      pluginNames.push(headersName);
    }
    return { upserts: ops, pluginNames };
  };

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

      const payload: QuickSitePayload = {
        name: trimmedName,
        domains,
        upstreams,
        path: path.trim() || "/",
        tls_mode: tlsMode,
        enable_reverse_proxy_headers: enableProxyHeaders,
        enable_compression: enableCompression,
        enable_security_headers: enableSecurityHeaders,
      };
      if (serverMode === "existing" && existingServer) {
        payload.existing_server = existingServer;
      } else if (effectiveAddr) {
        payload.addr = effectiveAddr;
      }
      if (tlsMode === "custom") {
        payload.tls_cert = tlsCert.trim();
        payload.tls_key = tlsKey.trim();
      }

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

    // Validate inputs for remaining scenarios before mutating any config.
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

    const checkCollisions = [
      Boolean(config.locations?.[trimmedName]),
      needsDirectory && Boolean(config.plugins?.[`${trimmedName}-static`]),
      scenario === "spa_api" &&
        (Boolean(config.locations?.[`${trimmedName}-api`]) ||
          Boolean(config.upstreams?.[`${trimmedName}-api`])),
      scenario !== "static" &&
        scenario !== "spa_api" &&
        Boolean(config.upstreams?.[trimmedName]),
      scenario === "auth_app" &&
        Boolean(config.plugins?.[`${trimmedName}-auth`]),
      scenario === "lan_only" &&
        Boolean(config.plugins?.[`${trimmedName}-lan-allow`]),
      enableCompression &&
        Boolean(config.plugins?.[`${trimmedName}-compression`]),
      enableSecurityHeaders &&
        Boolean(config.plugins?.[`${trimmedName}-security-headers`]),
      tlsMode !== "none" && Boolean(config.certificates?.[trimmedName]),
      (serverMode !== "existing" || !existingServer) &&
        Boolean(config.servers?.[trimmedName]),
    ].some(Boolean);

    if (checkCollisions) {
      toast.error(wizardI18n("nameExists", { name: trimmedName }));
      return;
    }

    setSubmitting(true);
    try {
      const { upserts: commonPluginUpserts, pluginNames: commonPlugins } =
        buildCommonPluginUpserts(trimmedName);
      const upserts: BatchUpsertOp[] = [...commonPluginUpserts];

      if (scenario === "static") {
        const staticPluginName = `${trimmedName}-static`;
        upserts.push({
          category: "plugin",
          name: staticPluginName,
          config: {
            category: "directory",
            path: trimmedDirPath,
            index: "/index.html",
            autoindex: autoIndex,
            ...(spaFallback ? { fallback: "index.html" } : {}),
          },
        });
        upserts.push({
          category: "location",
          name: trimmedName,
          config: {
            path: path.trim() || "/",
            ...(domains.length > 0 ? { host: domains.join(",") } : {}),
            plugins: [...commonPlugins, staticPluginName],
          },
        });
        const { upserts: tlsAndServerOps, createdServer } =
          buildTlsAndServerUpserts({
            trimmedName,
            domains,
            locationsToMount: [trimmedName],
          });
        upserts.push(...tlsAndServerOps);
        const batchResult = await batchUpdate({
          upserts,
          remark: "quick-site",
        });
        if (tlsMode !== "none") {
          await getCertificateInfos().catch(() => undefined);
        }
        const restartState = resolveBatchRestartState(
          batchResult,
          createdServer,
          serverMode !== "existing" || !existingServer,
        );
        const target: SavedVerificationState = {
          server: createdServer,
          location: trimmedName,
          upstream: staticPluginName,
          host: firstDomain,
          path: testPath,
          tlsMode,
          listenAddr: resolvedListenAddr,
          isStatic: true,
          ...restartState,
        };
        setRestartedNow(false);
        setSavedInfo(target);
        toast.success(wizardI18n("createSuccessTitle"), {
          description: wizardI18n("createStaticSuccessDescription", {
            server: createdServer,
            location: trimmedName,
            plugin: staticPluginName,
          }),
        });
        void runRouteVerification(target);
        return;
      }

      if (scenario === "spa_api") {
        const staticPluginName = `${trimmedName}-static`;
        const apiName = `${trimmedName}-api`;
        const effectiveApiPath = apiPath.trim() || "/api/";
        upserts.push({
          category: "plugin",
          name: staticPluginName,
          config: {
            category: "directory",
            path: trimmedDirPath,
            index: "/index.html",
            autoindex: autoIndex,
            ...(spaFallback ? { fallback: "index.html" } : {}),
          },
        });
        upserts.push({
          category: "upstream",
          name: apiName,
          config: {
            addrs: upstreams,
          },
        });
        upserts.push({
          category: "location",
          name: apiName,
          config: {
            path: effectiveApiPath,
            ...(domains.length > 0 ? { host: domains.join(",") } : {}),
            upstream: apiName,
            enable_reverse_proxy_headers: enableProxyHeaders,
            ...(stripApiPrefix
              ? {
                  rewrite: `^${escapeRegExp(effectiveApiPath.replace(/\/$/, ""))}/(.*) /$1`,
                }
              : {}),
            ...(commonPlugins.length > 0 ? { plugins: commonPlugins } : {}),
          },
        });
        upserts.push({
          category: "location",
          name: trimmedName,
          config: {
            path: path.trim() || "/",
            ...(domains.length > 0 ? { host: domains.join(",") } : {}),
            plugins: [...commonPlugins, staticPluginName],
          },
        });
        const { upserts: tlsAndServerOps, createdServer } =
          buildTlsAndServerUpserts({
            trimmedName,
            domains,
            locationsToMount: [apiName, trimmedName],
          });
        upserts.push(...tlsAndServerOps);
        const batchResult = await batchUpdate({
          upserts,
          remark: "quick-site",
        });
        if (tlsMode !== "none") {
          await getCertificateInfos().catch(() => undefined);
        }
        const restartState = resolveBatchRestartState(
          batchResult,
          createdServer,
          serverMode !== "existing" || !existingServer,
        );
        const target: SavedVerificationState = {
          server: createdServer,
          location: trimmedName,
          upstream: apiName,
          host: firstDomain,
          path: testPath,
          tlsMode,
          listenAddr: resolvedListenAddr,
          ...restartState,
        };
        setRestartedNow(false);
        setSavedInfo(target);
        toast.success(wizardI18n("createSuccessTitle"), {
          description: wizardI18n("createSuccessDescription", {
            server: createdServer,
            location: trimmedName,
            upstream: apiName,
          }),
        });
        void runRouteVerification(target);
        return;
      }

      // Proxy-backed scenarios: auth_app, docker, ws_grpc, lan_only
      const upstreamPayload: Record<string, unknown> = {
        addrs: upstreams,
      };
      if (scenario === "docker") {
        upstreamPayload.discovery = "docker";
      } else if (scenario === "ws_grpc") {
        if (realtimeMode === "websocket") {
          upstreamPayload.h1_upgrade = "websocket_only";
          upstreamPayload.read_timeout = "5m";
          upstreamPayload.idle_timeout = "5m";
        } else {
          upstreamPayload.alpn = "H2";
        }
      }
      upserts.push({
        category: "upstream",
        name: trimmedName,
        config: upstreamPayload,
      });

      const locationPlugins: string[] = [];
      if (scenario === "auth_app") {
        const authPluginName = `${trimmedName}-auth`;
        if (authType === "basic_auth") {
          upserts.push({
            category: "plugin",
            name: authPluginName,
            config: {
              category: "basic_auth",
              authorizations: encodedBasicAuths,
              hide_credentials: true,
            },
          });
        } else {
          upserts.push({
            category: "plugin",
            name: authPluginName,
            config: {
              category: "forward_auth",
              auth_url: forwardAuthUrl.trim(),
            },
          });
        }
        locationPlugins.push(authPluginName);
      } else if (scenario === "lan_only") {
        const lanPluginName = `${trimmedName}-lan-allow`;
        upserts.push({
          category: "plugin",
          name: lanPluginName,
          config: {
            category: "ip_restriction",
            type: "allow",
            ip_list: allowIps,
          },
        });
        locationPlugins.push(lanPluginName);
      }
      locationPlugins.push(...commonPlugins);

      upserts.push({
        category: "location",
        name: trimmedName,
        config: {
          path: path.trim() || "/",
          ...(domains.length > 0 ? { host: domains.join(",") } : {}),
          upstream: trimmedName,
          enable_reverse_proxy_headers: enableProxyHeaders,
          ...(scenario === "ws_grpc" && realtimeMode === "grpc_web"
            ? { grpc_web: true }
            : {}),
          ...(locationPlugins.length > 0 ? { plugins: locationPlugins } : {}),
        },
      });

      const { upserts: tlsAndServerOps, createdServer } =
        buildTlsAndServerUpserts({
          trimmedName,
          domains,
          locationsToMount: [trimmedName],
        });
      upserts.push(...tlsAndServerOps);
      const batchResult = await batchUpdate({
        upserts,
        remark: "quick-site",
      });
      if (tlsMode !== "none") {
        await getCertificateInfos().catch(() => undefined);
      }

      const restartState = resolveBatchRestartState(
        batchResult,
        createdServer,
        serverMode !== "existing" || !existingServer,
      );
      const target: SavedVerificationState = {
        server: createdServer,
        location: trimmedName,
        upstream: trimmedName,
        host: firstDomain,
        path: testPath,
        tlsMode,
        listenAddr: resolvedListenAddr,
        ...restartState,
      };
      setRestartedNow(false);
      setSavedInfo(target);
      toast.success(wizardI18n("createSuccessTitle"), {
        description: wizardI18n("createSuccessDescription", {
          server: createdServer,
          location: trimmedName,
          upstream: trimmedName,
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

  const routeVerifiedExact =
    Boolean(savedInfo) &&
    routeVerifyResult?.matched?.name === savedInfo?.location;
  const routeVerifiedAny = Boolean(routeVerifyResult?.matched);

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
            <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
              <div className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain px-5 py-5 sm:px-6">
                <div className="flex items-start gap-3 rounded-lg border border-ok/35 bg-ok/10 p-4">
                  <CheckCircle2 className="mt-0.5 size-5 shrink-0 text-ok" />
                  <div className="min-w-0 flex-1 space-y-1">
                    <p className="text-sm font-semibold text-foreground">
                      {wizardI18n("createSuccessTitle")}
                    </p>
                    <p className="text-xs leading-relaxed break-words text-secondary-foreground">
                      {savedInfo.isStatic
                        ? wizardI18n("createStaticSuccessDescription", {
                            server: savedInfo.server,
                            location: savedInfo.location,
                            plugin: savedInfo.upstream,
                          })
                        : wizardI18n("createSuccessDescription", {
                            server: savedInfo.server,
                            location: savedInfo.location,
                            upstream: savedInfo.upstream,
                          })}
                    </p>
                  </div>
                </div>

                {restartedNow ? (
                  <div className="flex items-center gap-2.5 rounded-lg border border-ok/35 bg-ok/10 px-4 py-3 text-xs text-foreground">
                    <CheckCircle2 className="size-4 shrink-0 text-ok" />
                    <span className="font-medium">{t("restartSuccess")}</span>
                  </div>
                ) : (
                  savedInfo.restartRequired && (
                    <div className="flex items-start gap-3 rounded-lg border border-warn/40 bg-warn/10 p-4">
                      <AlertTriangle className="mt-0.5 size-5 shrink-0 text-warn" />
                      <div className="min-w-0 flex-1 space-y-2.5">
                        <div className="space-y-1">
                          <p className="text-sm font-semibold text-foreground">
                            {wizardI18n("restartRequiredTitle")}
                          </p>
                          <p className="text-xs leading-relaxed break-words text-secondary-foreground">
                            {wizardI18n("restartRequiredDesc", {
                              server: savedInfo.server,
                              addr: savedInfo.listenAddr || "-",
                            })}
                          </p>
                        </div>
                        {savedInfo.restartItems.length > 0 && (
                          <div className="flex flex-wrap gap-1.5">
                            {savedInfo.restartItems.map((item) => (
                              <Badge
                                key={item}
                                variant="outline"
                                className="machine border-warn/40 bg-card/70 text-[11px] font-normal text-foreground"
                              >
                                {item}
                              </Badge>
                            ))}
                          </div>
                        )}
                        {!readOnly && !basicInfo.restart_unsupported ? (
                          <Button
                            type="button"
                            size="sm"
                            disabled={restartingNow}
                            className="cursor-pointer gap-1.5"
                            onClick={() => void handleRestartNow()}
                          >
                            {restartingNow ? (
                              <LoaderCircle className="size-3.5 animate-spin" />
                            ) : (
                              <PowerOff className="size-3.5" />
                            )}
                            {restartingNow
                              ? t("restartPending")
                              : wizardI18n("restartNowButton")}
                          </Button>
                        ) : (
                          <p className="text-xs leading-relaxed text-secondary-foreground">
                            {noRestartReason || t("readOnlyTips")}
                          </p>
                        )}
                      </div>
                    </div>
                  )
                )}

                <div className="space-y-3 rounded-lg border border-border bg-card p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="region-label">
                      {wizardI18n("verifyTitle")}
                    </span>
                    {verifyingRoute ? (
                      <Badge variant="outline" className="gap-1.5 text-xs">
                        <LoaderCircle className="size-3 animate-spin" />
                        {wizardI18n("verifyRunning")}
                      </Badge>
                    ) : routeVerifiedExact ? (
                      <Badge
                        variant="secondary"
                        className="gap-1 border border-ok/35 bg-ok/15 text-ok hover:bg-ok/20"
                      >
                        <CheckCircle2 className="size-3" />
                        {wizardI18n("verifyMatched")}
                      </Badge>
                    ) : routeVerifiedAny ? (
                      <Badge
                        variant="secondary"
                        className="gap-1 border border-warn/35 bg-warn/15 text-warn"
                      >
                        <AlertTriangle className="size-3" />
                        {wizardI18n("verifyDifferentRoute")}
                      </Badge>
                    ) : (
                      <Badge
                        variant="secondary"
                        className="gap-1 border border-warn/35 bg-warn/15 text-warn"
                      >
                        <AlertTriangle className="size-3" />
                        {wizardI18n("verifyPending")}
                      </Badge>
                    )}
                  </div>

                  {routeVerifyError ? (
                    <p className="min-w-0 break-words text-xs text-down">
                      {routeVerifyError}
                    </p>
                  ) : routeVerifyResult ? (
                    <div className="space-y-2 text-xs">
                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                        <span className="text-muted-foreground">
                          {wizardI18n("verifyServer")}:{" "}
                          <span className="machine font-medium text-foreground">
                            {routeVerifyResult.server}
                          </span>
                        </span>
                        <span className="text-muted-foreground">
                          {wizardI18n("verifyPath")}:{" "}
                          <span className="machine font-medium text-foreground">
                            {routeVerifyResult.normalized_path}
                          </span>
                        </span>
                      </div>
                      {routeVerifyResult.matched ? (
                        <div className="space-y-1.5 rounded border border-border bg-surface-subtle/50 p-2.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-muted-foreground">
                              {wizardI18n("verifyLocation")}:
                            </span>
                            <span className="machine font-medium text-foreground">
                              {routeVerifyResult.matched.name}
                            </span>
                            {routeVerifyResult.matched.upstream && (
                              <>
                                <span className="text-muted-foreground">→</span>
                                <span className="machine font-medium text-primary">
                                  {routeVerifyResult.matched.upstream}
                                </span>
                              </>
                            )}
                          </div>
                          {routeVerifyResult.matched.plugins.length > 0 && (
                            <div className="flex flex-wrap gap-1">
                              {routeVerifyResult.matched.plugins.map(
                                (p, idx) => (
                                  <Badge
                                    key={`${p}-${idx}`}
                                    variant="secondary"
                                    className="machine text-[11px] font-normal"
                                  >
                                    {idx + 1}. {p}
                                  </Badge>
                                ),
                              )}
                            </div>
                          )}
                        </div>
                      ) : (
                        <p className="text-muted-foreground">
                          {wizardI18n("verifyNoMatchHint")}
                        </p>
                      )}
                    </div>
                  ) : null}

                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-7 cursor-pointer gap-1.5 text-xs"
                      disabled={verifyingRoute}
                      onClick={() => void runRouteVerification(savedInfo)}
                    >
                      <Play className="size-3" />
                      {wizardI18n("verifyRetry")}
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="h-7 cursor-pointer gap-1.5 text-xs"
                      onClick={() => {
                        const diagnosticsUrl = `${DIAGNOSTICS}?server=${encodeURIComponent(savedInfo.server)}&path=${encodeURIComponent(savedInfo.path)}&host=${encodeURIComponent(savedInfo.host)}&autorun=1`;
                        setOpen(false);
                        navigate(diagnosticsUrl);
                      }}
                    >
                      {wizardI18n("testRoute")}
                    </Button>
                  </div>
                </div>

                {savedInfo.tlsMode === "local_ca" && (
                  <LocalCaTrustCard
                    previewUrl={buildLocalDevPreviewUrl(
                      savedInfo.host,
                      savedInfo.listenAddr,
                      savedInfo.path,
                    )}
                  />
                )}
              </div>

              <DialogFooter className="shrink-0 border-t border-border bg-surface-subtle px-5 py-3.5 sm:px-6">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => resetForm()}
                >
                  {wizardI18n("createAnother")}
                </Button>
                <Button
                  type="button"
                  onClick={() => {
                    resetForm();
                    setOpen(false);
                  }}
                >
                  {wizardI18n("done")}
                </Button>
              </DialogFooter>
            </div>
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
                  <div className="space-y-2 rounded-md border border-border bg-surface-subtle/50 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <button
                        type="button"
                        className="flex cursor-pointer items-center gap-1.5 text-xs font-medium text-foreground hover:text-primary"
                        onClick={handleToggleContainerPicker}
                      >
                        <Container className="size-3.5 text-primary" />
                        <span>{wizardI18n("pickContainerToggle")}</span>
                        {containerPickerOpen ? (
                          <ChevronUp className="size-3.5 text-muted-foreground" />
                        ) : (
                          <ChevronDown className="size-3.5 text-muted-foreground" />
                        )}
                      </button>
                      {containerPickerOpen && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          disabled={loadingContainers}
                          className="h-6 cursor-pointer gap-1 px-2 text-[11.5px]"
                          onClick={() => void fetchContainers()}
                        >
                          <RefreshCw
                            className={cn(
                              "size-3",
                              loadingContainers && "animate-spin",
                            )}
                          />
                          {wizardI18n("pickContainerRefresh")}
                        </Button>
                      )}
                    </div>

                    {containerPickerOpen && (
                      <div className="space-y-2 pt-1">
                        {scenario === "docker" && (
                          <p className="text-[11px] leading-relaxed text-muted-foreground">
                            {wizardI18n("pickContainerDockerNote")}
                          </p>
                        )}
                        {loadingContainers && !dockerResponse ? (
                          <div className="flex items-center gap-2 py-2 text-xs text-muted-foreground">
                            <LoaderCircle className="size-3.5 animate-spin" />
                            <span>{wizardI18n("pickContainerLoading")}</span>
                          </div>
                        ) : dockerError ||
                          (dockerResponse && !dockerResponse.available) ? (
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
                        ) : !dockerResponse ||
                          dockerResponse.containers.length === 0 ? (
                          <p className="py-1 text-xs text-muted-foreground">
                            {wizardI18n("pickContainerEmpty")}
                          </p>
                        ) : (
                          <div className="max-h-56 space-y-1.5 overflow-y-auto overscroll-contain pr-0.5">
                            {dockerResponse.containers.map((container) => {
                              const plan = deriveContainerExposePlan(container);
                              const canApply =
                                scenario === "docker"
                                  ? Boolean(
                                      plan.dockerLabelSelector || plan.upstream,
                                    )
                                  : plan.canExpose;
                              const displayTarget =
                                scenario === "docker" &&
                                plan.dockerLabelSelector
                                  ? plan.dockerLabelSelector
                                  : plan.upstream;
                              const portsText = formatDockerPorts(
                                container.ports,
                              ).join(", ");
                              const exposed = isContainerExposed(container);
                              const selected =
                                selectedContainerId === container.id;

                              return (
                                <button
                                  key={container.id}
                                  type="button"
                                  disabled={readOnly || !canApply}
                                  onClick={() =>
                                    handleSelectContainer(container)
                                  }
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
                                    <span className="machine truncate">
                                      {container.image}
                                    </span>
                                    <span>
                                      {container.status || container.state}
                                    </span>
                                    {portsText && (
                                      <span className="machine truncate">
                                        {portsText}
                                      </span>
                                    )}
                                    {exposed && (
                                      <span className="machine truncate text-ok">
                                        {wizardI18n(
                                          "pickContainerMatchedHint",
                                          {
                                            upstreams:
                                              container.matched_upstreams.join(
                                                ", ",
                                              ),
                                          },
                                        )}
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
                        const nextMode = v as
                          "none" | "acme" | "local_ca" | "custom";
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
