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
import { CommandPalette } from "@/components/command-palette";
import { QuickSiteWizard } from "@/components/quick-site-wizard";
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
import { lazy, Suspense, useState } from "react";
import { useIsCompact } from "@/hooks/use-mobile";

const DevBreakUiBar = import.meta.env.DEV
  ? lazy(() => import("@/dev/break-ui-bar"))
  : null;

/** Brand row lives under SidebarProvider so it can close the mobile sheet. */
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
  // The dashboard has no nav entry — it is reached through this row — so
  // without this the console showed no "you are here" at all on its own
  // landing page.
  const onDashboard = useLocation().pathname === HOME;

  return (
    <SidebarHeader
      className={cn(
        "h-12 shrink-0 justify-center p-0",
        isMobile && "border-b border-sidebar-border",
      )}
    >
      <div
        className={
          showBrand
            ? "flex h-full items-center gap-1.5 px-3"
            : "flex h-full w-full items-center justify-center"
        }
      >
        <Button
          size="icon"
          variant="ghost"
          aria-current={onDashboard ? "page" : undefined}
          className={cn(
            "size-8 shrink-0 cursor-pointer rounded-md",
            onDashboard && "bg-sidebar-primary/12 hover:bg-sidebar-primary/18",
          )}
          onClick={goHome}
        >
          <img
            width={20}
            height={20}
            src={Logo}
            alt="Pingap"
            className="rounded-md"
          />
        </Button>
        {showBrand && (
          <button
            type="button"
            className="flex min-w-0 flex-1 cursor-pointer items-center gap-1.5 text-left"
            onClick={(e) => {
              e.preventDefault();
              goHome();
            }}
          >
            <span
              className={cn(
                "shrink-0 text-base font-semibold tracking-tight",
                onDashboard ? "text-sidebar-primary" : "text-foreground",
              )}
            >
              Pingap
            </span>
            {!initialized && (
              <LoaderCircle className="h-3.5 w-3.5 shrink-0 animate-spin text-muted-foreground" />
            )}
            {version && (
              <span
                className="machine min-w-0 max-w-[104px] truncate rounded-full bg-sidebar-accent px-2 py-0.5 text-[11px] font-medium text-muted-foreground"
                title={version}
              >
                {version}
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
  const [quickSiteOpen, setQuickSiteOpen] = useState(false);
  const [quickSiteScenario, setQuickSiteScenario] = useState<
    "proxy" | "static"
  >("proxy");
  const [insecureBannerDismissed, setInsecureBannerDismissed] = useState(
    () => window.sessionStorage.getItem("pingap:dismissInsecureHttp") === "1",
  );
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
      await fetchBasicInfo();
      await fetchConfig();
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
          onOpenCommandPalette={() => setCommandOpen(true)}
        />
      </Sidebar>

      <SidebarInset className="min-h-0 overflow-hidden bg-background">
        <MainHeader
          onOpenCommandPalette={() => setCommandOpen(true)}
          devSlot={
            DevBreakUiBar ? (
              <Suspense fallback={null}>
                <DevBreakUiBar />
              </Suspense>
            ) : undefined
          }
        />
        {/* The sheet: inset 8px from the window's right and bottom edges,
            a 1px edge, 16px corners, no shadow. On a phone or a tablet the
            frame goes and the sheet is the screen. */}
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden border-t border-border bg-canvas lg:mx-2 lg:mb-2 lg:rounded-2xl lg:border">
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
      <CommandPalette
        open={commandOpen}
        onOpenChange={setCommandOpen}
        onOpenQuickSite={(scenario) => {
          setQuickSiteScenario(scenario);
          setQuickSiteOpen(true);
        }}
      />
      {!basicInfo.read_only && (
        <QuickSiteWizard
          hideTrigger
          open={quickSiteOpen}
          onOpenChange={setQuickSiteOpen}
          defaultScenario={quickSiteScenario}
        />
      )}
    </SidebarProvider>
  );
}
