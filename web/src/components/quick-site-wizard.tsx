import React, { useMemo, useState } from "react";
import { FolderOpen, Globe, LoaderCircle, Sparkles } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { useShallow } from "zustand/react/shallow";
import { useI18n } from "@/i18n";
import { DIAGNOSTICS } from "@/routers";
import { normalizeUpstreamAddressInput } from "@/helpers/config-relations";
import useConfigState, {
  type QuickSitePayload,
  type Server,
} from "@/states/config";
import { formatError } from "@/helpers/util";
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

function splitCommaList(value: string): string[] {
  return value
    .split(",")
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
  defaultScenario?: "proxy" | "static";
  hideTrigger?: boolean;
}

export function QuickSiteWizard({
  variant = "default",
  size = "sm",
  open: openProp,
  onOpenChange: onOpenChangeProp,
  defaultScenario = "proxy",
  hideTrigger = false,
}: QuickSiteWizardProps) {
  const wizardI18n = useI18n("quickSite");
  const commonI18n = useI18n();
  const navigate = useNavigate();
  const [config, createQuickSite, update] = useConfigState(
    useShallow((state) => [state.data, state.createQuickSite, state.update]),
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
  const [scenarioChoice, setScenarioChoice] = useState<
    "proxy" | "static" | null
  >(null);
  const scenario = scenarioChoice ?? defaultScenario;

  const [name, setName] = useState("");
  const [domainsInput, setDomainsInput] = useState("");
  const [upstreamsInput, setUpstreamsInput] = useState("");
  const [cleanedUrls, setCleanedUrls] = useState(false);
  const [dirPath, setDirPath] = useState("");
  const [spaFallback, setSpaFallback] = useState(true);
  const [autoIndex, setAutoIndex] = useState(false);
  const [path, setPath] = useState("/");
  const [serverMode, setServerMode] = useState<"new" | "existing">("new");
  const [existingServer, setExistingServer] = useState("");
  const [addr, setAddr] = useState("");
  const [tlsMode, setTlsMode] = useState<"none" | "acme" | "custom">("none");
  const [tlsCert, setTlsCert] = useState("");
  const [tlsKey, setTlsKey] = useState("");
  const [enableProxyHeaders, setEnableProxyHeaders] = useState(true);
  const [enableCompression, setEnableCompression] = useState(true);
  const [enableSecurityHeaders, setEnableSecurityHeaders] = useState(true);

  const resetForm = () => {
    setScenarioChoice(null);
    setNameTouched(false);
    setName("");
    setDomainsInput("");
    setUpstreamsInput("");
    setCleanedUrls(false);
    setDirPath("");
    setSpaFallback(true);
    setAutoIndex(false);
    setPath("/");
    setServerMode("new");
    setExistingServer(existingServers[0] || "");
    setAddr("");
    setTlsMode("none");
    setTlsCert("");
    setTlsKey("");
    setEnableProxyHeaders(true);
    setEnableCompression(true);
    setEnableSecurityHeaders(true);
  };

  const handleOpenChange = (nextOpen: boolean) => {
    resetForm();
    setOpen(nextOpen);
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
    addr.trim() || (tlsMode === "none" ? "0.0.0.0:80" : "0.0.0.0:443");

  const previewItems = useMemo(() => {
    const items: string[] =
      scenario === "static"
        ? [`Plugin: ${effectiveName}-static`, `Location: ${effectiveName}`]
        : [`Upstream: ${effectiveName}`, `Location: ${effectiveName}`];
    if (tlsMode !== "none") {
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
    effectiveName,
    effectiveAddr,
    tlsMode,
    enableCompression,
    enableSecurityHeaders,
    serverMode,
    existingServer,
    wizardI18n,
  ]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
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
    if (tlsMode === "custom" && (!tlsCert.trim() || !tlsKey.trim())) {
      toast.error(wizardI18n("customTlsRequired"));
      return;
    }

    const firstDomain = domains[0] || "";
    const testPath = toDiagnosticsTestPath(path);

    if (scenario === "static") {
      const trimmedDirPath = dirPath.trim();
      if (!trimmedDirPath) {
        toast.error(wizardI18n("dirPathRequired"));
        return;
      }
      const hasCollision =
        Boolean(config.locations?.[trimmedName]) ||
        Boolean(config.plugins?.[`${trimmedName}-static`]) ||
        (enableCompression &&
          Boolean(config.plugins?.[`${trimmedName}-compression`])) ||
        (enableSecurityHeaders &&
          Boolean(config.plugins?.[`${trimmedName}-security-headers`])) ||
        (tlsMode !== "none" && Boolean(config.certificates?.[trimmedName])) ||
        ((serverMode !== "existing" || !existingServer) &&
          Boolean(config.servers?.[trimmedName]));
      if (hasCollision) {
        toast.error(wizardI18n("nameExists", { name: trimmedName }));
        return;
      }

      setSubmitting(true);
      try {
        const hasTls = tlsMode !== "none";
        if (tlsMode === "acme") {
          await update("certificate", trimmedName, {
            domains: domains.join(","),
            acme: "lets_encrypt",
          });
        } else if (tlsMode === "custom") {
          await update("certificate", trimmedName, {
            ...(domains.length > 0 ? { domains: domains.join(",") } : {}),
            tls_cert: tlsCert.trim(),
            tls_key: tlsKey.trim(),
          });
        }

        const pluginNames: string[] = [];
        if (enableCompression) {
          const compressionName = `${trimmedName}-compression`;
          await update("plugin", compressionName, {
            category: "compression",
            gzip_level: 6,
            br_level: 6,
            zstd_level: 3,
          });
          pluginNames.push(compressionName);
        }
        if (enableSecurityHeaders) {
          const headersName = `${trimmedName}-security-headers`;
          await update("plugin", headersName, {
            category: "response_headers",
            preset: "security",
          });
          pluginNames.push(headersName);
        }

        const staticPluginName = `${trimmedName}-static`;
        await update("plugin", staticPluginName, {
          category: "directory",
          path: trimmedDirPath,
          index: "/index.html",
          autoindex: autoIndex,
          ...(spaFallback ? { fallback: "index.html" } : {}),
        });
        pluginNames.push(staticPluginName);

        await update("location", trimmedName, {
          path: path.trim() || "/",
          ...(domains.length > 0 ? { host: domains.join(",") } : {}),
          plugins: pluginNames,
        });

        let createdServer = trimmedName;
        if (serverMode === "existing" && existingServer) {
          createdServer = existingServer;
          const existingSrv = (useConfigState.getState().data.servers?.[
            existingServer
          ] || {}) as Partial<Server>;
          await update("server", existingServer, {
            ...existingSrv,
            locations: Array.from(
              new Set([...(existingSrv.locations || []), trimmedName]),
            ),
            ...(hasTls && existingSrv.global_certificates === undefined
              ? { global_certificates: true }
              : {}),
          });
        } else {
          await update("server", trimmedName, {
            addr: addr.trim() || (hasTls ? "0.0.0.0:443" : "0.0.0.0:80"),
            access_log: "combined",
            locations: [trimmedName],
            ...(hasTls ? { global_certificates: true, enabled_h2: true } : {}),
          });
        }

        const diagnosticsUrl = `${DIAGNOSTICS}?server=${encodeURIComponent(createdServer)}&path=${encodeURIComponent(testPath)}&host=${encodeURIComponent(firstDomain)}&autorun=1`;
        toast.success(wizardI18n("createSuccessTitle"), {
          description: wizardI18n("createSuccessDescription", {
            server: createdServer,
            location: trimmedName,
            upstream: staticPluginName,
          }),
          action: {
            label: wizardI18n("testRoute"),
            onClick: () => navigate(diagnosticsUrl),
          },
        });
        resetForm();
        setOpen(false);
      } catch (err) {
        toast.error(wizardI18n("createFailTitle"), {
          description: formatError(err),
        });
      } finally {
        setSubmitting(false);
      }
      return;
    }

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
    } else if (addr.trim()) {
      payload.addr = addr.trim();
    }
    if (tlsMode === "custom") {
      payload.tls_cert = tlsCert.trim();
      payload.tls_key = tlsKey.trim();
    }

    setSubmitting(true);
    try {
      const result = await createQuickSite(payload);
      const diagnosticsUrl = `${DIAGNOSTICS}?server=${encodeURIComponent(result.server)}&path=${encodeURIComponent(testPath)}&host=${encodeURIComponent(firstDomain)}&autorun=1`;
      toast.success(wizardI18n("createSuccessTitle"), {
        description: wizardI18n("createSuccessDescription", {
          server: result.server,
          location: result.location,
          upstream: result.upstream,
        }),
        action: {
          label: wizardI18n("testRoute"),
          onClick: () => navigate(diagnosticsUrl),
        },
      });
      resetForm();
      setOpen(false);
    } catch (err) {
      toast.error(wizardI18n("createFailTitle"), {
        description: formatError(err),
      });
    } finally {
      setSubmitting(false);
    }
  };

  return (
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

        <form
          onSubmit={handleSubmit}
          className="flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          <div className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain px-5 py-4 sm:px-6">
            <div className="space-y-1.5">
              <Label>{wizardI18n("scenarioLabel")}</Label>
              <div className="grid grid-cols-2 gap-1 rounded-lg border border-border bg-muted/75 p-1 dark:bg-input-surface">
                <button
                  type="button"
                  onClick={() => setScenarioChoice("proxy")}
                  className={
                    scenario === "proxy"
                      ? "flex cursor-pointer items-center justify-center gap-1.5 rounded-md bg-card px-3 py-1.5 text-xs font-medium text-foreground shadow-2xs transition-[background-color,color,transform] duration-150 ease-out active:scale-[0.98] dark:bg-surface-subtle"
                      : "flex cursor-pointer items-center justify-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium text-muted-foreground transition-[background-color,color,transform] duration-150 ease-out hover:text-foreground active:scale-[0.98]"
                  }
                >
                  <Globe className="size-3.5" />
                  <span>{wizardI18n("scenarioProxy")}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setScenarioChoice("static")}
                  className={
                    scenario === "static"
                      ? "flex cursor-pointer items-center justify-center gap-1.5 rounded-md bg-card px-3 py-1.5 text-xs font-medium text-foreground shadow-2xs transition-[background-color,color,transform] duration-150 ease-out active:scale-[0.98] dark:bg-surface-subtle"
                      : "flex cursor-pointer items-center justify-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium text-muted-foreground transition-[background-color,color,transform] duration-150 ease-out hover:text-foreground active:scale-[0.98]"
                  }
                >
                  <FolderOpen className="size-3.5" />
                  <span>{wizardI18n("scenarioStatic")}</span>
                </button>
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="qs-domains">{wizardI18n("domainsLabel")}</Label>
                <Input
                  id="qs-domains"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  className="machine"
                  value={domainsInput}
                  onChange={(e) => handleDomainsChange(e.target.value)}
                  placeholder={wizardI18n("domainsPlaceholder")}
                />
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

            {scenario === "proxy" ? (
              <div className="grid gap-3 sm:grid-cols-3">
                <div className="space-y-1.5 sm:col-span-2">
                  <Label htmlFor="qs-upstreams">
                    {wizardI18n("upstreamsLabel")}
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
                    onBlur={handleUpstreamsBlur}
                    placeholder={wizardI18n("upstreamsPlaceholder")}
                    required
                  />
                  {cleanedUrls && (
                    <p className="text-[11.5px] text-primary">
                      {wizardI18n("cleanedUrlsNotice")}
                    </p>
                  )}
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
            ) : (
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

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>{wizardI18n("tlsModeLabel")}</Label>
                <Select
                  value={tlsMode}
                  onValueChange={(v) =>
                    setTlsMode(v as "none" | "acme" | "custom")
                  }
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="none">
                      {wizardI18n("tlsModeNone")}
                    </SelectItem>
                    <SelectItem value="acme">
                      {wizardI18n("tlsModeAcme")}
                    </SelectItem>
                    <SelectItem value="custom">
                      {wizardI18n("tlsModeCustom")}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {existingServers.length > 0 ? (
                <div className="space-y-1.5">
                  <Label>{wizardI18n("serverTargetLabel")}</Label>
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
                    <SelectTrigger className="w-full">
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
                </div>
              )}
            </div>

            {existingServers.length > 0 && (
              <div className="space-y-1.5">
                {serverMode === "existing" ? (
                  <>
                    <Label>{wizardI18n("existingServerLabel")}</Label>
                    <Select
                      value={existingServer}
                      onValueChange={setExistingServer}
                    >
                      <SelectTrigger className="w-full">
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
                  </>
                )}
              </div>
            )}

            {tlsMode === "custom" && (
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label htmlFor="qs-cert">{wizardI18n("tlsCertLabel")}</Label>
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
                  <Label htmlFor="qs-key">{wizardI18n("tlsKeyLabel")}</Label>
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
              {scenario === "proxy" ? (
                <div className="flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-sm font-medium">
                      {wizardI18n("reverseProxyHeadersLabel")}
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {wizardI18n("reverseProxyHeadersHint")}
                    </p>
                  </div>
                  <Switch
                    className="shrink-0"
                    checked={enableProxyHeaders}
                    onCheckedChange={setEnableProxyHeaders}
                  />
                </div>
              ) : (
                <>
                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <p className="text-sm font-medium">
                        {wizardI18n("spaFallbackLabel")}
                      </p>
                      <p className="text-xs text-muted-foreground">
                        {wizardI18n("spaFallbackHint")}
                      </p>
                    </div>
                    <Switch
                      className="shrink-0"
                      checked={spaFallback}
                      onCheckedChange={setSpaFallback}
                    />
                  </div>
                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <p className="text-sm font-medium">
                        {wizardI18n("autoIndexLabel")}
                      </p>
                      <p className="text-xs text-muted-foreground">
                        {wizardI18n("autoIndexHint")}
                      </p>
                    </div>
                    <Switch
                      className="shrink-0"
                      checked={autoIndex}
                      onCheckedChange={setAutoIndex}
                    />
                  </div>
                </>
              )}

              <div className="flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-sm font-medium">
                    {wizardI18n("compressionLabel")}
                  </p>
                  <p className="text-xs text-muted-foreground">
                    {wizardI18n("compressionHint")}
                  </p>
                </div>
                <Switch
                  className="shrink-0"
                  checked={enableCompression}
                  onCheckedChange={setEnableCompression}
                />
              </div>

              <div className="flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-sm font-medium">
                    {wizardI18n("securityHeadersLabel")}
                  </p>
                  <p className="text-xs text-muted-foreground">
                    {wizardI18n("securityHeadersHint")}
                  </p>
                </div>
                <Switch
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
            <Button type="submit" disabled={submitting}>
              {submitting && <LoaderCircle className="size-4 animate-spin" />}
              {wizardI18n("submit")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
