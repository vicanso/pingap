import { defineConfig } from "vitepress";
import { withMermaid } from "vitepress-plugin-mermaid";

const github = "https://github.com/vicanso/pingap";

// Custom domain (pingap.io) serves at site root. Override for project pages:
//   DOCS_BASE=/pingap/ npm run docs:build
const base = process.env.DOCS_BASE || "/";

function pluginSidebar(prefix: string, labels: {
  overview: string;
  auth: string;
  access: string;
  traffic: string;
  content: string;
  ops: string;
}) {
  return [
    { text: labels.overview, link: `${prefix}/plugins/` },
    {
      text: labels.auth,
      collapsed: false,
      items: [
        { text: "basic_auth", link: `${prefix}/plugins/basic_auth` },
        { text: "key_auth", link: `${prefix}/plugins/key_auth` },
        { text: "jwt", link: `${prefix}/plugins/jwt` },
        { text: "combined_auth", link: `${prefix}/plugins/combined_auth` },
        { text: "hmac_auth", link: `${prefix}/plugins/hmac_auth` },
        { text: "oidc", link: `${prefix}/plugins/oidc` },
        { text: "forward_auth", link: `${prefix}/plugins/forward_auth` },
        { text: "csrf", link: `${prefix}/plugins/csrf` },
        { text: "credential_pool", link: `${prefix}/plugins/credential_pool` },
      ],
    },
    {
      text: labels.access,
      collapsed: false,
      items: [
        { text: "ip_restriction", link: `${prefix}/plugins/ip_restriction` },
        { text: "referer_restriction", link: `${prefix}/plugins/referer_restriction` },
        { text: "ua_restriction", link: `${prefix}/plugins/ua_restriction` },
        { text: "ja4_restriction", link: `${prefix}/plugins/ja4_restriction` },
        { text: "geo_restriction", link: `${prefix}/plugins/geo_restriction` },
        { text: "uri_block", link: `${prefix}/plugins/uri_block` },
        { text: "auto_ban", link: `${prefix}/plugins/auto_ban` },
      ],
    },
    {
      text: labels.traffic,
      collapsed: false,
      items: [
        { text: "limit", link: `${prefix}/plugins/limit` },
        { text: "token_quota", link: `${prefix}/plugins/token_quota` },
        { text: "llm_router", link: `${prefix}/plugins/llm_router` },
        { text: "bandwidth_limit", link: `${prefix}/plugins/bandwidth_limit` },
        { text: "traffic_splitting", link: `${prefix}/plugins/traffic_splitting` },
        { text: "mirror", link: `${prefix}/plugins/mirror` },
        { text: "cache", link: `${prefix}/plugins/cache` },
      ],
    },
    {
      text: labels.content,
      collapsed: false,
      items: [
        { text: "compression", link: `${prefix}/plugins/compression` },
        { text: "accept_encoding", link: `${prefix}/plugins/accept_encoding` },
        { text: "directory", link: `${prefix}/plugins/directory` },
        { text: "sub_filter", link: `${prefix}/plugins/sub_filter` },
        { text: "request_headers", link: `${prefix}/plugins/request_headers` },
        { text: "response_headers", link: `${prefix}/plugins/response_headers` },
        { text: "cors", link: `${prefix}/plugins/cors` },
        { text: "redirect", link: `${prefix}/plugins/redirect` },
        { text: "image_optim", link: `${prefix}/plugins/image_optim` },
        { text: "error_page", link: `${prefix}/plugins/error_page` },
      ],
    },
    {
      text: labels.ops,
      collapsed: false,
      items: [
        { text: "ping", link: `${prefix}/plugins/ping` },
        { text: "health", link: `${prefix}/plugins/health` },
        { text: "maintenance", link: `${prefix}/plugins/maintenance` },
        { text: "mock", link: `${prefix}/plugins/mock` },
        { text: "request_id", link: `${prefix}/plugins/request_id` },
        { text: "stats", link: `${prefix}/plugins/stats` },
        { text: "status_page", link: `${prefix}/plugins/status_page` },
        { text: "admin", link: `${prefix}/plugins/admin` },
      ],
    },
  ];
}

function crateSidebar(prefix: string, indexLabel: string) {
  const names = [
    "proxy",
    "core",
    "config",
    "plugin",
    "upstream",
    "location",
    "discovery",
    "health",
    "certificate",
    "acme",
    "cache",
    "logger",
    "performance",
    "otel",
    "webhook",
    "sentry",
    "pyroscope",
    "imageoptim",
    "util",
  ];
  return [
    { text: indexLabel, link: `${prefix}/crates/` },
    ...names.map((n) => ({ text: n, link: `${prefix}/crates/${n}` })),
  ];
}

function guideSidebar(prefix: string, labels: {
  modules: string;
  soloDeveloper: string;
  acme: string;
  tunneling: string;
  examples: string;
  upgrading: string;
}) {
  return [
    { text: labels.modules, link: `${prefix}/guide/modules` },
    { text: labels.soloDeveloper, link: `${prefix}/guide/solo-developer` },
    { text: labels.acme, link: `${prefix}/guide/acme-flow` },
    { text: labels.tunneling, link: `${prefix}/guide/tunneling` },
    { text: labels.examples, link: `${prefix}/guide/examples` },
    { text: labels.upgrading, link: `${prefix}/guide/upgrading` },
  ];
}

export default withMermaid(
  defineConfig({
    base,
    title: "Pingap",
    description:
      "High-performance reverse proxy powered by Cloudflare Pingora",
    cleanUrls: true,
    lastUpdated: false,
    ignoreDeadLinks: false,
    // Repo notes / tooling files that live next to the docs content
    srcExclude: ["**/BUILD.md", "**/node_modules/**"],

    head: [
      ["link", { rel: "icon", href: `${base}logo.png` }],
      ["meta", { name: "theme-color", content: "#0b6e4f" }],
    ],

    mermaid: {
      theme: "neutral",
    },

    // Inline code is text. Without this Vue fills in what stands between
    // two pairs of braces: the `{{title}}` of a template was shown as
    // nothing at all, and one that is no expression (`{{label.<key>}}`)
    // stopped the build. Fenced blocks have `v-pre` already.
    markdown: {
      config: (md) => {
        const render = md.renderer.rules.code_inline;
        md.renderer.rules.code_inline = (tokens, idx, options, env, self) => {
          tokens[idx].attrSet("v-pre", "");
          return render
            ? render(tokens, idx, options, env, self)
            : self.renderToken(tokens, idx, options);
        };
      },
    },

    themeConfig: {
      logo: "/logo.png",
      socialLinks: [{ icon: "github", link: github }],
      search: {
        provider: "local",
      },
      outline: {
        level: [2, 3],
      },
    },

    locales: {
      root: {
        label: "English",
        lang: "en",
        title: "Pingap",
        description:
          "High-performance reverse proxy powered by Cloudflare Pingora",
        themeConfig: {
          nav: [
            { text: "Guide", link: "/guide/modules" },
            { text: "Plugins", link: "/plugins/" },
            { text: "Crates", link: "/crates/" },
            { text: "Examples", link: "/guide/examples" },
            {
              text: "vLatest",
              items: [
                { text: "GitHub", link: github },
                { text: "Releases", link: `${github}/releases` },
              ],
            },
          ],
          sidebar: {
            "/guide/": guideSidebar("", {
              modules: "Architecture",
              soloDeveloper: "Solo Developer Handbook",
              acme: "ACME flow",
              tunneling: "Homelab Tunneling",
              examples: "Examples",
              upgrading: "Upgrading",
            }),
            "/plugins/": pluginSidebar("", {
              overview: "Overview",
              auth: "Authentication",
              access: "Access control",
              traffic: "Traffic",
              content: "Content",
              ops: "Operations",
            }),
            "/crates/": crateSidebar("", "Index"),
          },
          footer: {
            message: "Released under the Apache-2.0 License.",
            copyright: "Copyright © Pingap contributors",
          },
          docFooter: {
            prev: "Previous page",
            next: "Next page",
          },
          returnToTopLabel: "Return to top",
          sidebarMenuLabel: "Menu",
          darkModeSwitchLabel: "Appearance",
          lightModeSwitchTitle: "Switch to light theme",
          darkModeSwitchTitle: "Switch to dark theme",
        },
      },
      zh: {
        label: "中文",
        lang: "zh-CN",
        title: "Pingap",
        description: "基于 Cloudflare Pingora 的高性能反向代理",
        link: "/zh/",
        themeConfig: {
          nav: [
            { text: "指南", link: "/zh/guide/modules" },
            { text: "插件", link: "/zh/plugins/" },
            { text: "组件", link: "/zh/crates/" },
            { text: "示例", link: "/zh/guide/examples" },
            {
              text: "更多",
              items: [
                { text: "GitHub", link: github },
                { text: "Releases", link: `${github}/releases` },
              ],
            },
          ],
          sidebar: {
            "/zh/guide/": guideSidebar("/zh", {
              modules: "架构",
              soloDeveloper: "独立开发者实战手册",
              acme: "ACME 流程",
              tunneling: "内网穿透指南",
              examples: "示例",
              upgrading: "升级说明",
            }),
            "/zh/plugins/": pluginSidebar("/zh", {
              overview: "概览",
              auth: "认证与授权",
              access: "访问控制",
              traffic: "流量",
              content: "内容",
              ops: "运维",
            }),
            "/zh/crates/": crateSidebar("/zh", "索引"),
          },
          footer: {
            message: "基于 Apache-2.0 许可发布。",
            copyright: "Copyright © Pingap contributors",
          },
          docFooter: {
            prev: "上一页",
            next: "下一页",
          },
          returnToTopLabel: "回到顶部",
          sidebarMenuLabel: "菜单",
          darkModeSwitchLabel: "外观",
          lightModeSwitchTitle: "切换到浅色主题",
          darkModeSwitchTitle: "切换到深色主题",
          outlineTitle: "本页目录",
        },
      },
    },
  }),
);
