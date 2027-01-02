import React from "react";
import { cn } from "@/lib/utils";
import {
  AlertTriangle,
  Check,
  Sun,
  Moon,
  SunMoon,
  LoaderCircle,
  Cog,
  FileCode2,
  Wrench,
  ClipboardCopy,
  PowerOff,
  LogOut,
  Search,
  Layers,
  SlidersHorizontal,
} from "lucide-react";
import { HOME, goToConfig, goToLogin } from "@/routers";
import { useLocation } from "react-router-dom";
import { getLoginToken, removeLoginToken } from "@/states/token";
import { useTheme } from "@/components/theme-provider";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import {
  copyToClipboard,
  decodeBase64Utf8,
  encodeBase64Utf8,
  formatError,
  formatUptime,
} from "@/helpers/util";
import i18n from "@/i18n";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import request from "@/helpers/request";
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
import { SidebarTrigger } from "@/components/ui/sidebar";
import useBasicState from "@/states/basic";
import useConfigState from "@/states/config";
import useUiModeState, { resolveEffectiveUiMode } from "@/states/ui-mode";
import { useShallow } from "zustand/react/shallow";
export function MainHeader({
  className,
  onOpenCommandPalette,
  devSlot,
}: React.HTMLAttributes<HTMLDivElement> & {
  onOpenCommandPalette?: () => void;
  devSlot?: React.ReactNode;
}) {
  const { t } = useTranslation();

  const iconClassName = "mr-2 h-4 w-4";
  const { setTheme, theme } = useTheme();
  const lang = i18n.language;
  const [aesType, setAesType] = React.useState<"encrypt" | "decrypt">(
    "encrypt",
  );
  const [aesProcessing, setAesProcessing] = React.useState(false);
  const [aesData, setAesData] = React.useState({
    key: "",
    data: "",
  });
  const [aesResult, setAesResult] = React.useState("");

  const [base64Type, setBase64Type] = React.useState<"encode" | "decode">(
    "encode",
  );
  const [base64Input, setBase64Input] = React.useState("");
  const [base64Data, setBase64Data] = React.useState("");
  const [restartDialogOpen, setRestartDialogOpen] = React.useState(false);

  const [restart, fetchBasicInfo, basicInfo, initialized, offline, lastError] =
    useBasicState(
      useShallow((state) => [
        state.restart,
        state.fetch,
        state.data,
        state.initialized,
        state.offline,
        state.lastError,
      ]),
    );
  const [
    configData,
    pendingRestart,
    pendingRestartItems,
    clearPendingRestart,
  ] = useConfigState(
    useShallow((state) => [
      state.data,
      state.pendingRestart,
      state.pendingRestartItems,
      state.clearPendingRestart,
    ]),
  );
  const [explicitUiMode, setUiMode] = useUiModeState(
    useShallow((state) => [state.explicitMode, state.setMode]),
  );
  const uiMode = resolveEffectiveUiMode(explicitUiMode, configData);

  const prevStartTimeRef = React.useRef<number>(
    basicInfo.start_time > 0 ? basicInfo.start_time : 0,
  );
  React.useEffect(() => {
    const currentStartTime = basicInfo.start_time;
    if (currentStartTime <= 0) {
      return;
    }
    const prevStartTime = prevStartTimeRef.current;
    if (prevStartTime > 0 && currentStartTime !== prevStartTime) {
      clearPendingRestart();
    }
    prevStartTimeRef.current = currentStartTime;
  }, [basicInfo.start_time, clearPendingRestart]);

  const { pathname } = useLocation();
  React.useEffect(() => {
    if (!initialized || pathname === HOME) {
      return;
    }
    const canPoll =
      !(basicInfo.admin_auth_enabled ?? true) || Boolean(getLoginToken());
    if (!canPoll) {
      return;
    }
    let stopped = false;
    let inFlight = false;
    const heartbeat = () => {
      if (stopped || inFlight || document.hidden) {
        return;
      }
      inFlight = true;
      fetchBasicInfo()
        .catch((err: { status?: number }) => {
          if (err?.status === 401) {
            stopped = true;
            goToLogin();
          }
        })
        .finally(() => {
          inFlight = false;
        });
    };
    const timer = window.setInterval(heartbeat, 15_000);
    document.addEventListener("visibilitychange", heartbeat);
    return () => {
      stopped = true;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", heartbeat);
    };
  }, [initialized, pathname, basicInfo.admin_auth_enabled, fetchBasicInfo]);

  // Uptime is derived from a fixed start_time, so it only advances if something
  // re-renders. The dashboard polls /basic every 5s; every other page would
  // otherwise freeze this readout, which is worse than not showing it.
  // Stop ticking when the process is unreachable.
  const [, setTick] = React.useState(0);
  React.useEffect(() => {
    if (offline) {
      return;
    }
    const timer = setInterval(() => setTick((n) => n + 1), 30_000);
    return () => clearInterval(timer);
  }, [offline]);

  const handleAes = async () => {
    const secret = aesData.key.trim();
    const value = aesData.data;
    if (!secret || !value) {
      setAesResult("");
      return;
    }
    const key = `${secret}-${value}`;
    setAesProcessing(true);
    try {
      const { data } = await request.post<{
        value: string;
      }>("/aes", {
        category: aesType,
        key: secret,
        data: value,
      });
      if (key == `${secret}-${value}`) {
        setAesResult(data.value);
        const copied = await copyToClipboard(data.value);
        if (copied) {
          toast.success(t("header.copied"));
        } else {
          toast.error(t("copyConfigFail"));
        }
      }
    } catch (err) {
      toast.error(t("aesFail"), {
        description: formatError(err),
      });
    } finally {
      if (key == `${secret}-${value}`) {
        setAesProcessing(false);
      }
    }
  };

  const confirmRestart = async () => {
    // A restart that is refused says why: a new address that cannot be
    // bound, a replacement that did not come up.
    const toastId = toast.loading(t("restartPending"));
    try {
      await restart();
      clearPendingRestart();
      await fetchBasicInfo().catch(() => undefined);
      toast.success(t("restartSuccess"), { id: toastId });
    } catch (err) {
      toast.error(t("restartFail"), {
        id: toastId,
        description: formatError(err),
      });
    }
  };
  // Where this process cannot be restarted from the page - the first
  // process of a container, one in the foreground - the page says so
  // instead of offering it.
  const restartUnsupported: Record<string, string> = {
    container: t("restartUnsupportedContainer"),
    foreground: t("restartUnsupportedForeground"),
    platform: t("restartUnsupportedPlatform"),
  };
  const noRestart = basicInfo.restart_unsupported
    ? restartUnsupported[basicInfo.restart_unsupported] ||
      restartUnsupported.foreground
    : "";

  const showRestartBadge = pendingRestart || pendingRestartItems.length > 0;
  const pendingItemsPreview = pendingRestartItems.slice(0, 4).join(", ");
  const pendingExtraCount = Math.max(0, pendingRestartItems.length - 4);
  const restartTooltipParts = [
    t("saveRestartRequiredTitle"),
    pendingItemsPreview
      ? t("saveRestartRequiredDescription", {
          items:
            pendingExtraCount > 0
              ? `${pendingItemsPreview} (+${pendingExtraCount})`
              : pendingItemsPreview,
        })
      : t("diffDialog.restartRequiredDesc"),
  ];
  if (noRestart) {
    restartTooltipParts.push(noRestart);
  } else if (basicInfo.read_only) {
    restartTooltipParts.push(t("readOnlyTips"));
  }
  const restartTooltip = restartTooltipParts.join("\n");

  const zhLang = "zh";
  const enLang = "en";

  const isZh = lang === zhLang || lang.startsWith("zh");

  // Design mock: segmented 中文 / EN control in a padded pill.
  // Compact padding on small screens so the bar stays one row.
  const languageSwitch = (
    <div
      className="flex shrink-0 gap-0.5 whitespace-nowrap rounded-lg border border-border/80 bg-muted/75 p-[3px] dark:bg-canvas"
      role="group"
      aria-label="Language"
    >
      <button
        type="button"
        className={cn(
          "shrink-0 cursor-pointer whitespace-nowrap rounded-md px-2 py-1 text-[12.5px] font-medium transition-[color,background-color,transform] duration-150 ease-out active:scale-[0.98] xl:px-3",
          isZh
            ? "bg-card text-foreground shadow-2xs dark:bg-surface-subtle"
            : "text-muted-foreground hover:text-foreground",
        )}
        aria-pressed={isZh}
        onClick={() => {
          i18n.changeLanguage(zhLang);
        }}
      >
        中文
      </button>
      <button
        type="button"
        className={cn(
          "shrink-0 cursor-pointer whitespace-nowrap rounded-md px-2 py-1 text-[12.5px] font-medium transition-[color,background-color,transform] duration-150 ease-out active:scale-[0.98] xl:px-3",
          !isZh
            ? "bg-card text-foreground shadow-2xs dark:bg-surface-subtle"
            : "text-muted-foreground hover:text-foreground",
        )}
        aria-pressed={!isZh}
        onClick={() => {
          i18n.changeLanguage(enLang);
        }}
      >
        EN
      </button>
    </div>
  );

  const iconBtnClass =
    "size-8 shrink-0 cursor-pointer text-muted-foreground hover:text-foreground";

  // Proof of life, on every page. While you are half-way through editing an
  // upstream the one thing worth keeping on screen is that the process is
  // still up and still taking traffic.
  const showLiveMetrics = initialized && basicInfo.start_time > 0 && !offline;
  const uptime = showLiveMetrics ? formatUptime(basicInfo.start_time) : "";
  const offlineTitle = lastError
    ? `${t("header.offlineTips")}: ${lastError}`
    : t("header.offlineTips");
  const liveReadout = ((initialized && basicInfo.start_time > 0) || offline) && (
    <div
      title={offline ? offlineTitle : undefined}
      className="figure flex min-w-0 items-center gap-1.5 overflow-hidden rounded-full border border-border/75 bg-card/85 px-2 py-1 text-[12px] text-muted-foreground xl:gap-2 xl:px-2.5 dark:rounded-md dark:border-transparent dark:bg-transparent dark:px-1"
    >
      <span
        className={cn(
          "inline-flex size-1.5 shrink-0 rounded-full",
          offline ? "bg-down" : "bg-ok",
        )}
      />
      <span
        className={cn(
          "shrink-0 whitespace-nowrap font-medium",
          offline ? "text-down" : "text-ok dark:text-foreground",
        )}
      >
        {offline ? t("header.offline") : t("header.live")}
      </span>
      {basicInfo.pid && (
        <>
          <span className="hidden shrink-0 text-border lg:inline">·</span>
          <span
            className="machine hidden max-w-[140px] shrink-0 truncate whitespace-nowrap lg:inline"
            title={`PID ${basicInfo.pid}`}
          >
            PID <span className="text-foreground">{basicInfo.pid}</span>
          </span>
        </>
      )}
      {showLiveMetrics && (
        <>
          <span className="hidden shrink-0 text-border sm:inline">·</span>
          <span className="hidden shrink-0 whitespace-nowrap sm:inline">
            {t("header.concurrency")}{" "}
            <strong className="machine font-medium text-foreground">
              {basicInfo.processing.toLocaleString()}
            </strong>
          </span>
          {basicInfo.memory && (
            <>
              <span className="hidden shrink-0 text-border xl:inline">·</span>
              <span
                className="hidden max-w-[140px] shrink-0 truncate whitespace-nowrap xl:inline"
                title={basicInfo.memory}
              >
                {t("header.memory")}{" "}
                <strong className="machine font-medium text-foreground">
                  {basicInfo.memory}
                </strong>
              </span>
            </>
          )}
          {uptime && (
            <>
              <span className="hidden shrink-0 text-border 2xl:inline">·</span>
              <span
                className="hidden max-w-[120px] shrink-0 truncate whitespace-nowrap 2xl:inline"
                title={uptime}
              >
                {t("header.uptime")}{" "}
                <strong className="machine font-medium text-foreground">
                  {uptime}
                </strong>
              </span>
            </>
          )}
        </>
      )}
    </div>
  );

  const computeBase64 = (mode: "encode" | "decode", raw: string) => {
    if (!raw) {
      setBase64Data("");
      return;
    }
    try {
      if (mode === "encode") {
        setBase64Data(encodeBase64Utf8(raw));
      } else {
        const trimmed = raw.trim();
        if (!trimmed) {
          setBase64Data("");
          return;
        }
        setBase64Data(decodeBase64Utf8(trimmed));
      }
    } catch {
      // Half-typed or non-base64 input is the normal case here,
      // not a fault: just show nothing until it decodes.
      setBase64Data("");
    }
  };

  const copyText = async (value: string) => {
    if (!value) {
      return;
    }
    const ok = await copyToClipboard(value);
    if (ok) {
      toast.success(t("header.copied"));
    } else {
      toast.error(t("copyConfigFail"));
    }
  };

  const settingsMenu = (
    <>
      <DropdownMenu>
        <Tooltip>
          <TooltipTrigger asChild>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className={iconBtnClass}
                aria-label={t("header.settings")}
              >
                <Cog className="size-4" strokeWidth={1.8} />
              </Button>
            </DropdownMenuTrigger>
          </TooltipTrigger>
          <TooltipContent side="bottom">{t("header.settings")}</TooltipContent>
        </Tooltip>
        <DropdownMenuContent align="end">
          <DropdownMenuGroup>
            <DropdownMenuItem
              className="cursor-pointer"
              onClick={() => {
                setTheme("system");
              }}
            >
              {theme == "system" && <Check className={iconClassName} />}
              {theme != "system" && <SunMoon className={iconClassName} />}
              <span>{t("themeSystem")}</span>
            </DropdownMenuItem>
            <DropdownMenuItem
              className="cursor-pointer"
              onClick={() => {
                setTheme("dark");
              }}
            >
              {theme == "dark" && <Check className={iconClassName} />}
              {theme != "dark" && <Moon className={iconClassName} />}
              <span>{t("themeDark")}</span>
            </DropdownMenuItem>
            <DropdownMenuItem
              className="cursor-pointer"
              onClick={() => {
                setTheme("light");
              }}
            >
              {theme == "light" && <Check className={iconClassName} />}
              {theme != "light" && <Sun className={iconClassName} />}
              <span>{t("themeLight")}</span>
            </DropdownMenuItem>
          </DropdownMenuGroup>
          <DropdownMenuSeparator />
          <DropdownMenuGroup>
            <DropdownMenuItem
              className="cursor-pointer"
              onClick={() => setUiMode("simple")}
            >
              {uiMode === "simple" ? (
                <Check className={iconClassName} />
              ) : (
                <Layers className={iconClassName} />
              )}
              <span>
                {t("nav.uiModeLabel")}: {t("nav.uiModeSimple")}
              </span>
            </DropdownMenuItem>
            <DropdownMenuItem
              className="cursor-pointer"
              onClick={() => setUiMode("pro")}
            >
              {uiMode === "pro" ? (
                <Check className={iconClassName} />
              ) : (
                <SlidersHorizontal className={iconClassName} />
              )}
              <span>
                {t("nav.uiModeLabel")}: {t("nav.uiModePro")}
              </span>
            </DropdownMenuItem>
          </DropdownMenuGroup>
          {/* Language joins Settings on small screens to free the top bar. */}
          <DropdownMenuSeparator className="sm:hidden" />
          <DropdownMenuGroup className="sm:hidden">
            <DropdownMenuItem
              className="cursor-pointer"
              onClick={() => i18n.changeLanguage(zhLang)}
            >
              {isZh && <Check className={iconClassName} />}
              <span>中文</span>
            </DropdownMenuItem>
            <DropdownMenuItem
              className="cursor-pointer"
              onClick={() => i18n.changeLanguage(enLang)}
            >
              {!isZh && <Check className={iconClassName} />}
              <span>EN</span>
            </DropdownMenuItem>
          </DropdownMenuGroup>
          {!basicInfo.read_only && <DropdownMenuSeparator />}
          {!basicInfo.read_only && (
            <DropdownMenuItem
              className="cursor-pointer"
              onSelect={() => setRestartDialogOpen(true)}
            >
              <PowerOff className={iconClassName} />
              <span>{t("restart")}</span>
            </DropdownMenuItem>
          )}
          {Boolean(getLoginToken()) && (
            <>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                className="cursor-pointer"
                onClick={async () => {
                  await request.post("/logout").catch(() => undefined);
                  try {
                    window.sessionStorage.removeItem("pingap:returnTo");
                  } catch {
                    // Ignore storage errors in private browsing.
                  }
                  removeLoginToken();
                  goToLogin();
                }}
              >
                <LogOut className={iconClassName} />
                <span>{t("header.logout")}</span>
              </DropdownMenuItem>
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      {!basicInfo.read_only && (
        <AlertDialog
          open={restartDialogOpen}
          onOpenChange={setRestartDialogOpen}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>
                {noRestart ? t("restartUnsupportedTitle") : t("restartTitle")}
              </AlertDialogTitle>
              <AlertDialogDescription>
                {noRestart || t("restartDescription")}
              </AlertDialogDescription>
            </AlertDialogHeader>
            {pendingRestartItems.length > 0 && (
              <div className="rounded-md border border-warn/35 bg-warn/[0.08] px-3 py-2 text-xs text-foreground">
                <div className="mb-1 font-medium text-warn">
                  {t("diffDialog.restartItemsLabel")}:
                </div>
                <ul className="machine max-h-28 space-y-0.5 overflow-y-auto overscroll-contain text-[11px] leading-relaxed text-secondary-foreground">
                  {pendingRestartItems.map((item) => (
                    <li key={item} className="break-all">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <AlertDialogFooter>
              <AlertDialogCancel className="cursor-pointer">
                {noRestart ? t("confirm") : t("cancel")}
              </AlertDialogCancel>
              {!noRestart && (
                <AlertDialogAction
                  className="cursor-pointer"
                  onClick={confirmRestart}
                >
                  {t("confirm")}
                </AlertDialogAction>
              )}
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
    </>
  );

  const aesTab = (
    <TabsContent value="aes" className="mt-3">
      <div className="space-y-3">
        <div>
          <h4 className="text-sm font-medium leading-none">{t("aesGcm")}</h4>
          <p className="mt-1 text-xs text-muted-foreground">{t("aesTips")}</p>
        </div>
        <div
          className="inline-flex gap-0.5 rounded-lg border border-border bg-muted/75 p-[3px] dark:bg-input-surface"
          role="group"
          aria-label={t("aesGcm")}
        >
          {(["encrypt", "decrypt"] as const).map((mode) => (
            <button
              key={mode}
              type="button"
              className={cn(
                "cursor-pointer rounded-md px-3 py-1 text-xs font-medium transition-[color,background-color,transform] duration-150 ease-out active:scale-[0.98]",
                aesType === mode
                  ? "bg-card text-foreground shadow-2xs dark:bg-surface-subtle"
                  : "text-muted-foreground hover:text-foreground",
              )}
              aria-pressed={aesType === mode}
              onClick={() => setAesType(mode)}
            >
              {t(mode)}
            </button>
          ))}
        </div>
        <div className="space-y-2.5">
          <div className="space-y-1">
            <Label
              htmlFor="aes-secret"
              className="text-xs text-muted-foreground"
            >
              {t("secret")}
            </Label>
            <Input
              id="aes-secret"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              className="machine"
              value={aesData.key}
              onChange={(e) => {
                const key = e.target.value;
                setAesData((prev) => ({ ...prev, key }));
              }}
            />
          </div>
          <div className="space-y-1">
            <Label
              htmlFor="aes-input"
              className="text-xs text-muted-foreground"
            >
              {t("value")}
            </Label>
            <Input
              id="aes-input"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              className="machine"
              value={aesData.data}
              onChange={(e) => {
                const data = e.target.value;
                setAesData((prev) => ({ ...prev, data }));
              }}
            />
          </div>
          <Button
            type="button"
            size="sm"
            className="w-full cursor-pointer"
            disabled={aesProcessing || !aesData.key.trim() || !aesData.data}
            onClick={(e) => {
              e.preventDefault();
              handleAes();
            }}
          >
            {aesProcessing && (
              <LoaderCircle className="mr-2 size-3.5 animate-spin" />
            )}
            {t("header.computeAndCopy")}
          </Button>
          <div className="space-y-1">
            <Label
              htmlFor="aes-output"
              className="text-xs text-muted-foreground"
            >
              {t("result")}
            </Label>
            <div className="relative">
              <Input
                id="aes-output"
                className="machine pr-9"
                value={aesResult}
                readOnly
              />
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-label={t("header.copy")}
                disabled={!aesResult}
                className="absolute right-0.5 top-1/2 size-8 -translate-y-1/2 cursor-pointer text-muted-foreground hover:text-foreground"
                onClick={(e) => {
                  e.preventDefault();
                  copyText(aesResult);
                }}
              >
                <ClipboardCopy className="size-3.5" />
              </Button>
            </div>
          </div>
        </div>
      </div>
    </TabsContent>
  );

  const base64Tab = (
    <TabsContent value="base64" className="mt-3">
      <div className="space-y-3">
        <div>
          <h4 className="text-sm font-medium leading-none">{t("base64")}</h4>
          <p className="mt-1 text-xs text-muted-foreground">
            {t("base64Tips")}
          </p>
        </div>
        <div
          className="inline-flex gap-0.5 rounded-lg border border-border bg-muted/75 p-[3px] dark:bg-input-surface"
          role="group"
          aria-label={t("base64")}
        >
          {(["encode", "decode"] as const).map((mode) => (
            <button
              key={mode}
              type="button"
              className={cn(
                "cursor-pointer rounded-md px-3 py-1 text-xs font-medium transition-[color,background-color,transform] duration-150 ease-out active:scale-[0.98]",
                base64Type === mode
                  ? "bg-card text-foreground shadow-2xs dark:bg-surface-subtle"
                  : "text-muted-foreground hover:text-foreground",
              )}
              aria-pressed={base64Type === mode}
              onClick={() => {
                setBase64Type(mode);
                computeBase64(mode, base64Input);
              }}
            >
              {t(mode)}
            </button>
          ))}
        </div>
        <div className="space-y-2.5">
          <div className="space-y-1">
            <Label
              htmlFor="b64-input"
              className="text-xs text-muted-foreground"
            >
              {t("value")}
            </Label>
            <Input
              id="b64-input"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              className="machine"
              value={base64Input}
              onChange={(e) => {
                const raw = e.target.value;
                setBase64Input(raw);
                computeBase64(base64Type, raw);
              }}
            />
          </div>
          <div className="space-y-1">
            <Label
              htmlFor="b64-output"
              className="text-xs text-muted-foreground"
            >
              {t("result")}
            </Label>
            <div className="relative">
              <Input
                id="b64-output"
                className="machine pr-9"
                value={base64Data}
                readOnly
              />
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-label={t("header.copy")}
                disabled={!base64Data}
                className="absolute right-0.5 top-1/2 size-8 -translate-y-1/2 cursor-pointer text-muted-foreground hover:text-foreground"
                onClick={(e) => {
                  e.preventDefault();
                  copyText(base64Data);
                }}
              >
                <ClipboardCopy className="size-3.5" />
              </Button>
            </div>
          </div>
        </div>
      </div>
    </TabsContent>
  );

  return (
    <header
      className={cn(
        "flex h-[calc(3rem+env(safe-area-inset-top))] min-h-12 shrink-0 items-center gap-1.5 bg-background pt-[env(safe-area-inset-top)] pr-[max(0.75rem,env(safe-area-inset-right))] pl-[max(0.75rem,env(safe-area-inset-left))] xl:gap-2 xl:pr-[max(1.25rem,env(safe-area-inset-right))] xl:pl-[max(1.25rem,env(safe-area-inset-left))]",
        className,
      )}
    >
      <SidebarTrigger className={cn(iconBtnClass, "-ml-0.5")} />
      <div className="mx-0.5 h-4 w-px shrink-0 bg-border xl:mx-1" />
      {liveReadout}
      <div className="flex-1" />
      <div className="flex shrink-0 items-center gap-1 sm:gap-1.5 xl:gap-2">
        {showRestartBadge &&
          (basicInfo.read_only ? (
            <Tooltip>
              <TooltipTrigger asChild>
                <span
                  role="status"
                  title={restartTooltip}
                  className="inline-flex h-7 shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-warn/35 bg-warn/15 px-2.5 text-xs font-medium text-warn"
                >
                  <AlertTriangle className="size-3.5 shrink-0" />
                  <span className="max-w-[116px] truncate sm:max-w-none">
                    {t("restartRequiredBadge")}
                  </span>
                </span>
              </TooltipTrigger>
              <TooltipContent
                side="bottom"
                className="max-w-xs whitespace-pre-line text-xs"
              >
                {restartTooltip}
              </TooltipContent>
            </Tooltip>
          ) : (
            <Tooltip>
              <TooltipTrigger asChild>
                <button
                  type="button"
                  title={restartTooltip}
                  onClick={() => setRestartDialogOpen(true)}
                  className="inline-flex h-8 shrink-0 cursor-pointer items-center gap-1.5 whitespace-nowrap rounded-full border border-warn/40 bg-warn/15 px-2.5 text-xs font-medium text-warn transition-[color,background-color,transform] duration-150 ease-out hover:bg-warn/20 active:scale-[0.98]"
                >
                  <AlertTriangle className="size-3.5 shrink-0" />
                  <span className="max-w-[116px] truncate sm:max-w-none">
                    {t("restartRequiredBadge")}
                  </span>
                </button>
              </TooltipTrigger>
              <TooltipContent
                side="bottom"
                className="max-w-xs whitespace-pre-line text-xs"
              >
                {restartTooltip}
              </TooltipContent>
            </Tooltip>
          ))}
        {onOpenCommandPalette && (
          <>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className={cn(iconBtnClass, "md:hidden")}
              aria-label={t("header.search")}
              onClick={onOpenCommandPalette}
            >
              <Search className="size-4" strokeWidth={1.8} />
            </Button>
            <button
              type="button"
              onClick={onOpenCommandPalette}
              className="hidden h-8 shrink-0 cursor-pointer items-center gap-1.5 whitespace-nowrap rounded-md border border-border bg-card/70 px-2 text-xs text-muted-foreground transition-[color,background-color,transform] duration-150 ease-out hover:bg-card hover:text-foreground active:scale-[0.98] md:inline-flex xl:gap-2 xl:px-2.5"
            >
              <Search className="size-3.5 shrink-0" />
              <span>{t("header.search")}</span>
              <kbd className="machine rounded border border-border bg-muted px-1 py-0.5 text-[10px] leading-none">
                ⌘K
              </kbd>
            </button>
          </>
        )}
        {/* Language pill is wide; on phones it moves into Settings. */}
        <div className="hidden shrink-0 sm:block">{languageSwitch}</div>
        {devSlot}
        <Popover>
          <Tooltip>
            <TooltipTrigger asChild>
              <PopoverTrigger asChild>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className={iconBtnClass}
                  aria-label={t("header.tools")}
                >
                  <Wrench className="size-4" strokeWidth={1.8} />
                </Button>
              </PopoverTrigger>
            </TooltipTrigger>
            <TooltipContent side="bottom">{t("header.tools")}</TooltipContent>
          </Tooltip>
          <PopoverContent
            className="w-[min(400px,calc(100vw-2rem))]"
            align="end"
          >
            <Tabs defaultValue="base64" className="w-full">
              <TabsList className="grid w-full grid-cols-2">
                <TabsTrigger value="base64">Base64</TabsTrigger>
                <TabsTrigger value="aes">AES</TabsTrigger>
              </TabsList>
              {base64Tab}
              {aesTab}
            </Tabs>
          </PopoverContent>
        </Popover>
        <Tooltip>
          <TooltipTrigger asChild>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className={iconBtnClass}
              aria-label={t("header.config")}
              onClick={(e) => {
                e.preventDefault();
                goToConfig();
              }}
            >
              <FileCode2 className="size-4" strokeWidth={1.8} />
            </Button>
          </TooltipTrigger>
          <TooltipContent side="bottom">{t("header.config")}</TooltipContent>
        </Tooltip>
        {settingsMenu}
      </div>
    </header>
  );
}
