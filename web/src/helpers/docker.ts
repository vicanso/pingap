export interface LocalDockerPort {
  ip?: string | null;
  private_port: number;
  public_port?: number | null;
  type: string;
}

export interface LocalDockerContainer {
  id: string;
  name: string;
  image: string;
  state: string;
  status: string;
  ports: LocalDockerPort[];
  network_ips: string[];
  labels?: Record<string, string>;
  suggested_upstream?: string | null;
  matched_upstreams: string[];
}

export interface DockerContainersResponse {
  available: boolean;
  error?: string | null;
  containers: LocalDockerContainer[];
}

export interface ContainerExposePlan {
  name: string;
  upstream: string;
  domains: string;
  dockerLabelSelector: string;
  canExpose: boolean;
}

export function sanitizeContainerSiteName(rawName: string): string {
  const cleaned = rawName
    .trim()
    .replace(/^\/+/, "")
    .replace(/[^a-zA-Z0-9._-]+/g, "-")
    .replace(/^[-.]+|[-.]+$/g, "");
  return cleaned;
}

function isWildcardDockerBindIp(ip: string): boolean {
  return !ip || ip === "0.0.0.0" || ip === "::" || ip === "[::]";
}

function formatHostForPort(host: string): string {
  if (host.includes(":") && !host.startsWith("[")) {
    return `[${host}]`;
  }
  return host;
}

export function deriveContainerUpstream(
  container: LocalDockerContainer,
): string {
  const suggested = container.suggested_upstream?.trim();
  if (suggested) {
    return suggested;
  }

  for (const port of container.ports) {
    if (typeof port.public_port === "number" && port.public_port > 0) {
      const rawIp = port.ip?.trim() || "";
      const host = isWildcardDockerBindIp(rawIp)
        ? "127.0.0.1"
        : formatHostForPort(rawIp);
      return `${host}:${port.public_port}`;
    }
  }

  const firstIp = container.network_ips
    .find((ip) => ip.trim().length > 0)
    ?.trim();
  const firstPrivatePort = container.ports.find(
    (port) => port.private_port > 0,
  )?.private_port;
  if (firstIp && firstPrivatePort) {
    return `${formatHostForPort(firstIp)}:${firstPrivatePort}`;
  }

  return "";
}

export function deriveContainerDockerLabelSelector(
  container: LocalDockerContainer,
): string {
  const label = container.labels?.["pingap.label"]?.trim();
  if (!label) {
    return "";
  }
  const selector = label.includes("=") ? label : `pingap.label=${label}`;
  const firstPort = container.ports.find(
    (port) => port.private_port > 0,
  )?.private_port;
  return firstPort ? `${selector}:${firstPort}` : selector;
}

export function deriveContainerExposePlan(
  container: LocalDockerContainer,
): ContainerExposePlan {
  const name = sanitizeContainerSiteName(container.name);
  const upstream = deriveContainerUpstream(container);
  const domains = container.labels?.["pingap.host"]?.trim() || "";
  const dockerLabelSelector = deriveContainerDockerLabelSelector(container);
  return {
    name,
    upstream,
    domains,
    dockerLabelSelector,
    canExpose: upstream.length > 0,
  };
}

export function formatDockerPorts(ports: LocalDockerPort[]): string[] {
  return ports.map((port) => {
    const proto = port.type || "tcp";
    if (typeof port.public_port === "number" && port.public_port > 0) {
      const rawIp = port.ip?.trim() || "";
      const prefix = !isWildcardDockerBindIp(rawIp)
        ? `${formatHostForPort(rawIp)}:`
        : "";
      return `${prefix}${port.public_port} -> ${port.private_port}/${proto}`;
    }
    return `${port.private_port}/${proto}`;
  });
}

export function isContainerExposed(container: LocalDockerContainer): boolean {
  return (
    Array.isArray(container.matched_upstreams) &&
    container.matched_upstreams.length > 0
  );
}
