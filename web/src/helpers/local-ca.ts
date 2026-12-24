export interface LocalDevUpstreamPreset {
  label: string;
  value: string;
}

export const LOCAL_DEV_UPSTREAM_PRESETS: LocalDevUpstreamPreset[] = [
  { label: "Vite (5173)", value: "127.0.0.1:5173" },
  { label: "Next / Node (3000)", value: "127.0.0.1:3000" },
  { label: "Go / Rust (8080)", value: "127.0.0.1:8080" },
  { label: "Python (8000)", value: "127.0.0.1:8000" },
];

export const LOCAL_DEV_LISTEN_ADDR_PRESETS: string[] = [
  "127.0.0.1:8443",
  "127.0.0.1:443",
];

export interface LocalCaTrustCommand {
  os: "macos" | "linux" | "windows";
  command: string;
}

export function triggerPemDownload(pem: string, filename = "rootCA.pem"): void {
  const blob = new Blob([pem], { type: "application/x-pem-file" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

export function buildLocalCaTrustCommands(
  certFilename = "rootCA.pem",
): LocalCaTrustCommand[] {
  return [
    {
      os: "macos",
      command: `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "${certFilename}"`,
    },
    {
      os: "linux",
      command: `sudo cp "${certFilename}" /usr/local/share/ca-certificates/pingap-local-root-ca.crt && sudo update-ca-certificates`,
    },
    {
      os: "windows",
      command: `certutil -addstore -f "ROOT" "${certFilename}"`,
    },
  ];
}

export function extractListenPort(listenAddr: string): string {
  const firstEntry = listenAddr.split(",")[0]?.trim() || "";
  if (!firstEntry) {
    return "";
  }
  const ipv6Match = firstEntry.match(/^\[[^\]]+\]:(\d+)$/);
  if (ipv6Match) {
    return ipv6Match[1];
  }
  const colonIdx = firstEntry.lastIndexOf(":");
  if (colonIdx !== -1) {
    const port = firstEntry.slice(colonIdx + 1).trim();
    if (/^\d+$/.test(port)) {
      return port;
    }
  }
  return "";
}

export function buildLocalDevPreviewUrl(
  domainsInput: string | string[],
  listenAddr: string,
  pathInput = "/",
): string {
  const rawList = Array.isArray(domainsInput)
    ? domainsInput
    : domainsInput.split(/[\n,]+/);
  const firstDomain =
    rawList.map((item) => item.trim()).find(Boolean) || "app.localhost";
  const host = firstDomain.startsWith("*.")
    ? `app.${firstDomain.slice(2)}`
    : firstDomain;
  const formattedHost =
    host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const port = extractListenPort(listenAddr);
  const portSuffix = port && port !== "443" ? `:${port}` : "";
  const rawPath = pathInput.trim() || "/";
  const normalizedPath = rawPath.startsWith("/") ? rawPath : `/${rawPath}`;
  return `https://${formattedHost}${portSuffix}${normalizedPath}`;
}
