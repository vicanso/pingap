export type AcmeChallengeType = "http-01" | "tls-alpn-01" | "dns-01";
export type PreflightStatus = "ok" | "warn" | "fail";

export interface PreflightCheck {
  id: string;
  status: PreflightStatus;
  code: string;
  detail: string;
  hint?: string;
}

export interface CertPreflightRequest {
  domains: string[];
  challenge?: AcmeChallengeType;
  dns_provider?: string;
  dns_service_url?: string;
}

export interface CertPreflightResponse {
  ok: boolean;
  recommend_local_ca: boolean;
  checks: PreflightCheck[];
}

export function splitPreflightDomains(
  raw?: string | string[] | null,
): string[] {
  if (Array.isArray(raw)) {
    return raw.map((item) => item.trim()).filter(Boolean);
  }
  if (!raw) {
    return [];
  }
  return raw
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

export function deriveCertificateChallenge(cert: {
  dns_challenge?: boolean | null;
  tls_alpn_challenge?: boolean | null;
}): AcmeChallengeType {
  if (cert.dns_challenge) {
    return "dns-01";
  }
  if (cert.tls_alpn_challenge) {
    return "tls-alpn-01";
  }
  return "http-01";
}

export function buildCertificatePreflightPayload(input: {
  domains?: string | string[] | null;
  dns_challenge?: boolean | null;
  tls_alpn_challenge?: boolean | null;
  dns_provider?: string | null;
  dns_service_url?: string | null;
}): CertPreflightRequest {
  const domains = splitPreflightDomains(input.domains);
  const challenge = deriveCertificateChallenge(input);
  const payload: CertPreflightRequest = {
    domains,
    challenge,
  };
  if (challenge === "dns-01") {
    const provider = input.dns_provider?.trim();
    const serviceUrl = input.dns_service_url?.trim();
    if (provider) {
      payload.dns_provider = provider;
    }
    if (serviceUrl) {
      payload.dns_service_url = serviceUrl;
    }
  }
  return payload;
}

export function buildQuickSitePreflightPayload(
  domainsRaw?: string | string[] | null,
): CertPreflightRequest {
  return {
    domains: splitPreflightDomains(domainsRaw),
    challenge: "http-01",
  };
}
