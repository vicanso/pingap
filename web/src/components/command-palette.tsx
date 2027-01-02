import React from "react";
import { useNavigate } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { useShallow } from "zustand/react/shallow";
import {
  Activity,
  AppWindow,
  Archive,
  Ban,
  BarChart3,
  Container,
  Database,
  FileCode2,
  FileUp,
  FolderOpen,
  Globe,
  History,
  LayoutDashboard,
  Network,
  PlugZap,
  Plus,
  Radio,
  Server,
  ShieldCheck,
  Sparkles,
  TrendingUpDown,
  Webhook,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command";
import { cn } from "@/lib/utils";
import useConfigState from "@/states/config";
import useBasicState from "@/states/basic";
import useUiModeState, {
  isNavVisibleInMode,
  resolveEffectiveUiMode,
} from "@/states/ui-mode";
import { useI18n } from "@/i18n";
import { deriveSitesFromConfig } from "@/helpers/sites";
import {
  BASIC,
  CACHE,
  CERTIFICATES,
  CONFIG,
  DIAGNOSTICS,
  HOME,
  LOCATIONS,
  PLUGINS,
  SERVERS,
  SITES,
  STATS,
  STORAGES,
  STREAMS,
  UPSTREAMS,
} from "@/routers";

interface CommandPaletteProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onOpenQuickSite?: (scenario: "proxy" | "static") => void;
}

export function CommandPalette({
  open,
  onOpenChange,
  onOpenQuickSite,
}: CommandPaletteProps) {
  const { t } = useTranslation();
  const cmdI18n = useI18n("commandPalette");
  const homeI18n = useI18n("home");
  const navI18n = useI18n("nav");
  const serverI18n = useI18n("server");
  const streamI18n = useI18n("stream");
  const locationI18n = useI18n("location");
  const upstreamI18n = useI18n("upstream");
  const pluginI18n = useI18n("plugin");
  const certificateI18n = useI18n("certificate");
  const storageI18n = useI18n("storage");
  const navigate = useNavigate();

  const [config, certificateInfos] = useConfigState(
    useShallow((state) => [state.data, state.certificateInfos]),
  );
  const basicInfo = useBasicState((state) => state.data);
  const explicitUiMode = useUiModeState((state) => state.explicitMode);
  const uiMode = resolveEffectiveUiMode(explicitUiMode, config);

  React.useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        onOpenChange(!open);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onOpenChange]);

  const go = (to: string) => {
    onOpenChange(false);
    navigate(to);
  };

  const pages = [
    {
      label: navI18n("home"),
      to: HOME,
      icon: LayoutDashboard,
      keywords: ["dashboard", "overview", "home"],
    },
    {
      label: navI18n("stats"),
      to: STATS,
      icon: BarChart3,
      keywords: [
        "stats",
        "traffic",
        "analytics",
        "hosts",
        "locations",
        "bandwidth",
        "tokens",
      ],
    },
    {
      label: navI18n("sites"),
      to: SITES,
      icon: Globe,
      keywords: ["sites", "domains", "hosts", "https", "tls", "routes"],
    },
    {
      label: navI18n("server"),
      to: SERVERS,
      icon: Server,
      keywords: ["servers", "listen", "ports"],
    },
    {
      label: navI18n("stream"),
      to: STREAMS,
      icon: Network,
      keywords: ["streams", "tcp", "sni", "l4", "passthrough"],
    },
    {
      label: navI18n("location"),
      to: LOCATIONS,
      icon: Webhook,
      keywords: ["locations", "routes", "proxy"],
    },
    {
      label: navI18n("upstream"),
      to: UPSTREAMS,
      icon: TrendingUpDown,
      keywords: ["upstreams", "backends", "pools"],
    },
    {
      label: navI18n("plugin"),
      to: PLUGINS,
      icon: PlugZap,
      keywords: ["plugins", "middleware"],
    },
    {
      label: navI18n("certificate"),
      to: CERTIFICATES,
      icon: ShieldCheck,
      keywords: ["certificates", "tls", "ssl", "acme"],
    },
    {
      label: navI18n("basic"),
      to: BASIC,
      icon: AppWindow,
      keywords: ["basic", "threads", "logs"],
    },
    {
      label: navI18n("storage"),
      to: STORAGES,
      icon: Container,
      keywords: ["storages", "secrets", "include", "includes"],
    },
    {
      label: navI18n("cache"),
      to: CACHE,
      icon: Database,
      keywords: ["cache", "purge", "lookup", "tinyufo", "ttl", "hit"],
    },
    {
      label: t("tomlTitle"),
      to: CONFIG,
      icon: FileCode2,
      keywords: ["config", "toml", "hcl", "kdl", "import"],
    },
    {
      label: t("configPage.backupTab"),
      to: `${CONFIG}?tab=backup`,
      icon: Archive,
      keywords: [
        "backup",
        "restore",
        "export",
        "encrypt",
        "备份",
        "恢复",
        "导出",
      ],
    },
    {
      label: t("history.snapshotsFallbackTitle"),
      to: `${CONFIG}?tab=snapshots`,
      icon: History,
      keywords: [
        "snapshot",
        "snapshots",
        "rollback",
        "diff",
        "history",
        "快照",
        "回滚",
        "差异",
      ],
    },
    {
      label: navI18n("diagnostics"),
      to: DIAGNOSTICS,
      icon: Activity,
      keywords: [
        "diagnostics",
        "debug",
        "route",
        "simulator",
        "events",
        "5xx",
        "dry_run",
      ],
    },
    {
      label: t("diagnostics.tabLiveRequests"),
      to: `${DIAGNOSTICS}?tab=live-requests`,
      icon: Radio,
      keywords: [
        "live",
        "requests",
        "stream",
        "sse",
        "traffic",
        "实时",
        "请求流",
        "流量",
      ],
    },
    {
      label: t("diagnostics.tabBannedIps"),
      to: `${DIAGNOSTICS}?tab=bans`,
      icon: Ban,
      keywords: [
        "ban",
        "bans",
        "banned",
        "ip",
        "unban",
        "auto_ban",
        "封禁",
        "解封",
        "黑名单",
      ],
    },
  ].map((page) => ({
    ...page,
    isProOnly: !isNavVisibleInMode(page.to.split("?")[0], uiMode, config),
  }));

  const entities: {
    id: string;
    name: string;
    category: string;
    detail?: string;
    tone?: "warn" | "down";
    to: string;
    icon: React.ComponentType<{ className?: string }>;
  }[] = [];

  if (open) {
    deriveSitesFromConfig(
      config,
      certificateInfos,
      basicInfo.upstream_healthy_status,
    ).forEach((site) => {
      const tone =
        site.healthTone === "down"
          ? "down"
          : site.healthTone === "degraded"
            ? "warn"
            : undefined;
      const ports = site.servers
        .map((s) => s.addr)
        .filter(Boolean)
        .join(", ");
      const target = site.upstreams.map((u) => u.name).join(", ");
      entities.push({
        id: `site:${site.id}`,
        name: site.isCatchAll ? site.id : site.domains.join(", "),
        category: navI18n("sites"),
        detail: [ports, target].filter(Boolean).join(" → "),
        tone,
        to: `${SITES}?name=${encodeURIComponent(site.id)}`,
        icon: Globe,
      });
    });

    Object.entries(config.servers || {})
      .sort(([a], [b]) => a.localeCompare(b))
      .forEach(([name, server]) => {
        entities.push({
          id: `server:${name}`,
          name,
          category: navI18n("server"),
          detail: server.addr,
          to: `${SERVERS}?name=${encodeURIComponent(name)}`,
          icon: Server,
        });
      });

    Object.entries(config.streams || {})
      .sort(([a], [b]) => a.localeCompare(b))
      .forEach(([name, stream]) => {
        entities.push({
          id: `stream:${name}`,
          name,
          category: navI18n("stream"),
          detail: stream.addr,
          to: `${STREAMS}?name=${encodeURIComponent(name)}`,
          icon: Network,
        });
      });

    Object.entries(config.locations || {})
      .sort(([a], [b]) => a.localeCompare(b))
      .forEach(([name, loc]) => {
        entities.push({
          id: `location:${name}`,
          name,
          category: navI18n("location"),
          detail: [loc.host, loc.path || "/"].filter(Boolean).join(" "),
          to: `${LOCATIONS}?name=${encodeURIComponent(name)}`,
          icon: Webhook,
        });
      });

    Object.entries(config.upstreams || {})
      .sort(([a], [b]) => a.localeCompare(b))
      .forEach(([name, upstream]) => {
        const status = basicInfo.upstream_healthy_status?.[name];
        const tone = status
          ? status.healthy === 0
            ? "down"
            : status.healthy < status.total
              ? "warn"
              : undefined
          : undefined;
        entities.push({
          id: `upstream:${name}`,
          name,
          category: navI18n("upstream"),
          detail: (upstream.addrs || []).map((a) => a.split(" ")[0]).join(", "),
          tone,
          to: `${UPSTREAMS}?name=${encodeURIComponent(name)}`,
          icon: TrendingUpDown,
        });
      });

    Object.entries(config.plugins || {})
      .sort(([a], [b]) => a.localeCompare(b))
      .forEach(([name, plugin]) => {
        entities.push({
          id: `plugin:${name}`,
          name,
          category: navI18n("plugin"),
          detail: (plugin.category as string) || "",
          to: `${PLUGINS}?name=${encodeURIComponent(name)}`,
          icon: PlugZap,
        });
      });

    Object.entries(config.certificates || {})
      .sort(([a], [b]) => a.localeCompare(b))
      .forEach(([name, cert]) => {
        entities.push({
          id: `certificate:${name}`,
          name,
          category: navI18n("certificate"),
          detail: cert.domains,
          to: `${CERTIFICATES}?name=${encodeURIComponent(name)}`,
          icon: ShieldCheck,
        });
      });

    Object.entries(config.storages || {})
      .sort(([a], [b]) => a.localeCompare(b))
      .forEach(([name, storage]) => {
        entities.push({
          id: `storage:${name}`,
          name,
          category: navI18n("storage"),
          detail: storage.category,
          to: `${STORAGES}?name=${encodeURIComponent(name)}`,
          icon: Container,
        });
      });
  }

  const creates = basicInfo.read_only
    ? []
    : [
        ...(onOpenQuickSite
          ? [
              {
                route: SITES,
                label: homeI18n("quickStartProxyTitle"),
                onSelect: () => {
                  onOpenChange(false);
                  onOpenQuickSite("proxy");
                },
                icon: Sparkles,
                keywords: [
                  "quick",
                  "site",
                  "proxy",
                  "wizard",
                  "new",
                  "新建",
                  "添加",
                  "创建",
                ],
              },
              {
                route: SITES,
                label: homeI18n("quickStartStaticTitle"),
                onSelect: () => {
                  onOpenChange(false);
                  onOpenQuickSite("static");
                },
                icon: FolderOpen,
                keywords: [
                  "quick",
                  "static",
                  "spa",
                  "directory",
                  "new",
                  "新建",
                  "添加",
                  "创建",
                ],
              },
            ]
          : []),
        {
          route: CONFIG,
          label: homeI18n("quickStartImportTitle"),
          to: `${CONFIG}?tab=import&format=nginx`,
          icon: FileUp,
          keywords: [
            "import",
            "migrate",
            "nginx",
            "caddy",
            "toml",
            "导入",
            "新建",
          ],
        },
        {
          route: SERVERS,
          label: serverI18n("add"),
          to: `${SERVERS}?name=*`,
          keywords: ["new", "add", "create", "server", "新建", "添加", "创建"],
        },
        {
          route: STREAMS,
          label: streamI18n("add"),
          to: `${STREAMS}?name=*`,
          keywords: [
            "new",
            "add",
            "create",
            "stream",
            "tcp",
            "sni",
            "新建",
            "添加",
            "创建",
          ],
        },
        {
          route: LOCATIONS,
          label: locationI18n("add"),
          to: `${LOCATIONS}?name=*`,
          keywords: [
            "new",
            "add",
            "create",
            "location",
            "新建",
            "添加",
            "创建",
          ],
        },
        {
          route: UPSTREAMS,
          label: upstreamI18n("add"),
          to: `${UPSTREAMS}?name=*`,
          keywords: [
            "new",
            "add",
            "create",
            "upstream",
            "新建",
            "添加",
            "创建",
          ],
        },
        {
          route: PLUGINS,
          label: pluginI18n("add"),
          to: `${PLUGINS}?name=*`,
          keywords: ["new", "add", "create", "plugin", "新建", "添加", "创建"],
        },
        {
          route: CERTIFICATES,
          label: certificateI18n("add"),
          to: `${CERTIFICATES}?name=*`,
          keywords: [
            "new",
            "add",
            "create",
            "certificate",
            "新建",
            "添加",
            "创建",
          ],
        },
        {
          route: STORAGES,
          label: storageI18n("add"),
          to: `${STORAGES}?name=*`,
          keywords: [
            "new",
            "add",
            "create",
            "storage",
            "include",
            "新建",
            "添加",
            "创建",
          ],
        },
      ].map((item) => ({
        ...item,
        isProOnly: !isNavVisibleInMode(item.route, uiMode, config),
      }));

  return (
    <CommandDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t("header.search")}
      description={cmdI18n("placeholder")}
    >
      <CommandInput
        autoCapitalize="none"
        autoCorrect="off"
        spellCheck={false}
        enterKeyHint="search"
        placeholder={cmdI18n("placeholder")}
      />
      <CommandList className="max-h-[380px]">
        <CommandEmpty>{cmdI18n("empty")}</CommandEmpty>
        <CommandGroup heading={cmdI18n("pagesGroup")}>
          {pages.map((page) => {
            const Icon = page.icon;
            return (
              <CommandItem
                key={page.to}
                value={`page ${page.label}`}
                keywords={page.keywords}
                className="cursor-pointer"
                onSelect={() => go(page.to)}
              >
                <Icon className="size-4 shrink-0" />
                <span className="min-w-0 flex-1 truncate">{page.label}</span>
                {page.isProOnly && (
                  <Badge
                    variant="outline"
                    className="ml-auto shrink-0 px-1.5 py-0 text-[10px] font-medium text-muted-foreground"
                  >
                    {navI18n("uiModePro")}
                  </Badge>
                )}
              </CommandItem>
            );
          })}
        </CommandGroup>

        {entities.length > 0 && (
          <>
            <CommandSeparator />
            <CommandGroup heading={cmdI18n("entitiesGroup")}>
              {entities.map((entity) => {
                const Icon = entity.icon;
                return (
                  <CommandItem
                    key={entity.id}
                    value={`${entity.category} ${entity.name} ${entity.detail || ""}`}
                    keywords={[
                      entity.category,
                      entity.name,
                      entity.detail || "",
                    ]}
                    className="cursor-pointer"
                    onSelect={() => go(entity.to)}
                  >
                    <Icon className="size-4 shrink-0" />
                    <span
                      className="min-w-0 flex-1 truncate font-medium"
                      title={entity.name}
                    >
                      {entity.name}
                    </span>
                    <Badge
                      variant="secondary"
                      className="shrink-0 rounded-full px-1.5 py-0 text-[10px] font-normal text-muted-foreground"
                    >
                      {entity.category}
                    </Badge>
                    {entity.tone && (
                      <span
                        className={cn(
                          "size-1.5 shrink-0 rounded-full",
                          entity.tone === "down" ? "bg-down" : "bg-warn",
                        )}
                      />
                    )}
                    {entity.detail && (
                      <span
                        className="machine ml-2 max-w-[42%] shrink-0 truncate text-xs text-muted-foreground"
                        title={entity.detail}
                      >
                        {entity.detail}
                      </span>
                    )}
                  </CommandItem>
                );
              })}
            </CommandGroup>
          </>
        )}

        {creates.length > 0 && (
          <>
            <CommandSeparator />
            <CommandGroup heading={cmdI18n("createGroup")}>
              {creates.map((item) => {
                const Icon = "icon" in item && item.icon ? item.icon : Plus;
                return (
                  <CommandItem
                    key={item.label}
                    value={`create ${item.label}`}
                    keywords={item.keywords}
                    className="cursor-pointer"
                    onSelect={() => {
                      if ("onSelect" in item && item.onSelect) {
                        item.onSelect();
                      } else if (item.to) {
                        go(item.to);
                      }
                    }}
                  >
                    <Icon className="size-4 shrink-0" />
                    <span className="min-w-0 flex-1 truncate">
                      {item.label}
                    </span>
                    {item.isProOnly && (
                      <Badge
                        variant="outline"
                        className="ml-auto shrink-0 px-1.5 py-0 text-[10px] font-medium text-muted-foreground"
                      >
                        {navI18n("uiModePro")}
                      </Badge>
                    )}
                  </CommandItem>
                );
              })}
            </CommandGroup>
          </>
        )}
      </CommandList>
    </CommandDialog>
  );
}
