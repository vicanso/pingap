import { Outlet, useLocation } from "react-router-dom";
import {
  Sidebar,
  SidebarHeader,
  SidebarProvider,
  SidebarInset,
  useSidebar,
} from "@/components/ui/sidebar";
import { MainSidebar } from "@/components/sidebar-nav";
import { MainHeader } from "@/components/header";
import Logo from "@/assets/pingap.png";
import useBasicState from "@/states/basic";
import { useShallow } from "zustand/react/shallow";
import useConfigState from "@/states/config";
import { Button } from "@/components/ui/button";
import { AlertTriangle, LoaderCircle, X } from "lucide-react";
import { toast } from "sonner";
import { goToHome, goToLogin, HOME } from "@/routers";
import { cn } from "@/lib/utils";
import { useAsync } from "react-async-hook";
import HTTPError from "@/helpers/http-error";
import { formatError } from "@/helpers/util";
import { useTranslation } from "react-i18next";
import { lazy, Suspense, useEffect, useState } from "react";
import { useIsCompact } from "@/hooks/use-mobile";

const CommandPalette = lazy(() =>
  import("@/components/command-palette").then((m) => ({
    default: m.CommandPalette,
  })),
);
const QuickSiteWizard = lazy(() =>
  import("@/components/quick-site-wizard").then((m) => ({
    default: m.QuickSiteWizard,
  })),
);

const DevBreakUiBar = import.meta.env.DEV
  ? lazy(() => import("@/dev/break-ui-bar"))
  : null;

function LazyOverlayFallback() {
  return (
    <div
      role="status"
      aria-live="polite"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/40"
    >
      <div className="flex items-center justify-center rounded-lg border border-border bg-card p-3 shadow-md">
        <LoaderCircle className="size-4 animate-spin text-muted-foreground" />
      </div>
    </div>
  );
}

function BrandHeader({
  showBrand,
  initialized,
  version,
}: {
  showBrand: boolean;
  initialized: boolean;
  version?: string;
}) {
  const { isMobile, setOpenMobile } = useSidebar();
  const goHome = () => {
    if (isMobile) {
      setOpenMobile(false);
    }
    goToHome();
  };
  const onDashboard = useLocation().pathname === HOME;
  const formattedVersion = version
    ? version.startsWith("v")
      ? version
      : `v${version}`
    : "";

  return (
    <SidebarHeader
      className={cn(
        "h-12 shrink-0 justify-center p-0",
        isMobile && "border-b border-sidebar-border",
      )}
    >
      <div
        className={cn(
          showBrand
            ? "flex h-full items-center gap-2 px-3"
            : "flex h-full w-full items-center justify-center",
          showBrand && isMobile && "pr-11",
        )}
      >
        <Button
          size="icon"
          variant="ghost"
          aria-current={onDashboard ? "page" : undefined}
          className={cn(
            "size-7 shrink-0 cursor-pointer rounded-lg border border-sidebar-border bg-card p-0 hover:bg-sidebar-accent dark:bg-surface-subtle",
            onDashboard && "border-sidebar-primary/45",
          )}
          onClick={goHome}
        >
          <img
            width={18}
            height={18}
            src={Logo}
            alt="Pingap"
            className="rounded-sm"
          />
        </Button>
        {showBrand && (
          <button
            type="button"
            className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 text-left"
            onClick={(e) => {
              e.preventDefault();
              goHome();
            }}
          >
            <span className="shrink-0 text-base font-semibold tracking-tight text-foreground">
              Pingap
            </span>
            {!initialized && (
              <LoaderCircle className="h-3.5 w-3.5 shrink-0 animate-spin text-muted-foreground" />
            )}
            {formattedVersion && (
              <span
                className="machine ml-auto min-w-0 max-w-[104px] truncate rounded border border-sidebar-border bg-card px-1.5 py-0.5 text-[11px] font-medium text-muted-foreground dark:bg-surface-subtle"
                title={formattedVersion}
              >
                {formattedVersion}
              </span>
            )}
          </button>
        )}
      </div>
    </SidebarHeader>
  );
}

export default function Root() {
  const key = "sidebarOpen";
  const sidebarOpen = window.localStorage.getItem(key);
  const [open, setOpen] = useState(sidebarOpen == "true" || !sidebarOpen);
  const [commandOpen, setCommandOpen] = useState(false);
  const [commandLoaded, setCommandLoaded] = useState(false);
  const [quickSiteOpen, setQuickSiteOpen] = useState(false);
  const [quickSiteLoaded, setQuickSiteLoaded] = useState(false);
  const [quickSiteScenario, setQuickSiteScenario] = useState<
    "proxy" | "static"
  >("proxy");
  const [insecureBannerDismissed, setInsecureBannerDismissed] = useState(
    () => window.sessionStorage.getItem("pingap:dismissInsecureHttp") === "1",
  );

  // Register ⌘K / Ctrl+K in Root until CommandPalette mounts so the chunk is
  // not fetched on first load while keeping the first shortcut press working.
  useEffect(() => {
    if (commandLoaded) {
      return;
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandLoaded(true);
        setCommandOpen(true);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [commandLoaded]);

  const openCommandPalette = () => {
    setCommandLoaded(true);
    setCommandOpen(true);
  };
  // The mobile sheet is always full width; ignore the desktop collapse state there.
  const isMobile = useIsCompact();
  const showBrand = open || isMobile;
  const { t } = useTranslation();
  const [fetchBasicInfo, basicInfo] = useBasicState(
    useShallow((state) => [state.fetch, state.data]),
  );
  const [fetchConfig, initialized, getCertificateInfos] = useConfigState(
    useShallow((state) => [
      state.fetch,
      state.initialized,
      state.getCertificateInfos,
    ]),
  );

  useAsync(async () => {
    try {
      await Promise.all([fetchBasicInfo(), fetchConfig()]);
      await getCertificateInfos().catch(() => undefined);
    } catch (err) {
      const status = ((err as HTTPError)?.status || 0) as number;
      if (status == 401) {
        goToLogin();
        return;
      }
      toast.error(t("fetchFail"), {
        description: formatError(err),
      });
    }
  }, []);

  return (
    <SidebarProvider
      open={open}
      onOpenChange={(open) => {
        window.localStorage.setItem(key, open.toString());
        setOpen(open);
      }}
    >
      {/* The sidebar and the top bar are one frame, with no rule between
          them and the sheet the page sits on. */}
      <Sidebar
        collapsible="icon"
        className="border-r-0 group-data-[side=left]:border-r-0"
      >
        {/* h-12 matches MainHeader so brand row and top bar share one baseline */}
        <BrandHeader
          showBrand={showBrand}
          initialized={initialized}
          version={basicInfo.version}
        />
        <MainSidebar
          sidebarOpen={open}
          onOpenCommandPalette={openCommandPalette}
        />
      </Sidebar>

      <SidebarInset className="min-h-0 overflow-hidden bg-background">
        <MainHeader
          onOpenCommandPalette={openCommandPalette}
          devSlot={
            DevBreakUiBar ? (
              <Suspense fallback={null}>
                <DevBreakUiBar />
              </Suspense>
            ) : undefined
          }
        />
        {/* The sheet: inset from the window's right and bottom edges,
            a 1px edge, rounded corners, no shadow. On a phone or a tablet the
            frame goes and the sheet is the screen. */}
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden border-t border-border bg-canvas lg:mr-3 lg:mb-3 lg:ml-0.5 lg:rounded-xl lg:border">
          {basicInfo.admin_insecure_http && !insecureBannerDismissed && (
            <div
              role="alert"
              className="flex shrink-0 items-start gap-2.5 border-b border-warn/35 bg-warn/12 px-4 py-2.5 text-xs text-foreground sm:px-5"
            >
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
              <p className="min-w-0 flex-1 leading-relaxed break-words">
                <span className="font-semibold">
                  {t("root.insecureHttpTitle")}{" "}
                </span>
                <span className="text-secondary-foreground">
                  {t("root.insecureHttpDesc")}
                </span>
              </p>
              <button
                type="button"
                onClick={() => {
                  window.sessionStorage.setItem(
                    "pingap:dismissInsecureHttp",
                    "1",
                  );
                  setInsecureBannerDismissed(true);
                }}
                aria-label={t("root.dismissBanner")}
                title={t("root.dismissBanner")}
                className="shrink-0 cursor-pointer rounded p-1 text-muted-foreground transition-colors hover:bg-warn/20 hover:text-foreground"
              >
                <X className="size-3.5" />
              </button>
            </div>
          )}
          <Outlet />
        </div>
      </SidebarInset>
      {(commandLoaded || commandOpen) && (
        <Suspense fallback={commandOpen ? <LazyOverlayFallback /> : null}>
          <CommandPalette
            open={commandOpen}
            onOpenChange={setCommandOpen}
            onOpenQuickSite={(scenario) => {
              setQuickSiteScenario(scenario);
              setQuickSiteLoaded(true);
              setQuickSiteOpen(true);
            }}
          />
        </Suspense>
      )}
      {!basicInfo.read_only && (quickSiteLoaded || quickSiteOpen) && (
        <Suspense fallback={quickSiteOpen ? <LazyOverlayFallback /> : null}>
          <QuickSiteWizard
            hideTrigger
            open={quickSiteOpen}
            onOpenChange={setQuickSiteOpen}
            defaultScenario={quickSiteScenario}
          />
        </Suspense>
      )}
    </SidebarProvider>
  );
}
