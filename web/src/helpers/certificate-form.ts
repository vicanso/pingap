export type CertSourceFilter = "all" | "acme" | "local_ca" | "custom";

export interface CertificateFormLike {
  domains?: string;
  tls_cert?: string;
  tls_key?: string;
  acme?: string;
  local_ca?: boolean;
  dns_challenge?: boolean;
  tls_alpn_challenge?: boolean;
  dns_provider?: string;
  dns_service_url?: string;
  acme_directory?: string;
  acme_ca?: string;
  acme_eab_kid?: string;
  acme_eab_hmac?: string;
  acme_contact?: string;
  acme_key_type?: string;
}

export function detectCertSourceFilter(
  cert: CertificateFormLike,
): CertSourceFilter {
  if (cert.local_ca) {
    return "local_ca";
  }
  if (cert.acme) {
    return "acme";
  }
  if (cert.tls_cert || cert.tls_key) {
    return "custom";
  }
  return "all";
}

function hasNonEmptyString(value: unknown): boolean {
  return typeof value === "string" && value.trim().length > 0;
}

const ACME_EXCLUSIVE_KEYS = [
  "acme",
  "dns_challenge",
  "tls_alpn_challenge",
  "dns_provider",
  "dns_service_url",
  "acme_directory",
  "acme_ca",
  "acme_eab_kid",
  "acme_eab_hmac",
  "acme_contact",
  "acme_key_type",
] as const;

const LOCAL_CA_CONFLICT_KEYS = [
  ...ACME_EXCLUSIVE_KEYS,
  "tls_cert",
  "tls_key",
] as const;

const ACME_CONFLICT_KEYS = ["local_ca", "tls_cert", "tls_key"] as const;

const CUSTOM_CONFLICT_KEYS = [...ACME_EXCLUSIVE_KEYS, "local_ca"] as const;

export function getCertConflictKeys(
  sourceFilter: CertSourceFilter,
): readonly string[] {
  switch (sourceFilter) {
    case "local_ca":
      return LOCAL_CA_CONFLICT_KEYS;
    case "acme":
      return ACME_CONFLICT_KEYS;
    case "custom":
      return CUSTOM_CONFLICT_KEYS;
    default:
      return [];
  }
}

function resolveCertificateSaveMode(
  existingCert: CertificateFormLike | undefined,
  merged: Record<string, unknown>,
  sourceFilter: CertSourceFilter,
): "local_ca" | "acme" | "custom" | null {
  if (sourceFilter !== "all") {
    return sourceFilter;
  }

  const hasLocalCa = merged.local_ca === true;
  const hasAcme = hasNonEmptyString(merged.acme);
  const hasCustomPem =
    hasNonEmptyString(merged.tls_cert) || hasNonEmptyString(merged.tls_key);

  const activeCount =
    Number(hasLocalCa) + Number(hasAcme) + Number(hasCustomPem);
  if (activeCount === 0) {
    return null;
  }
  if (activeCount === 1) {
    if (hasLocalCa) {
      return "local_ca";
    }
    if (hasAcme) {
      return "acme";
    }
    return "custom";
  }

  // In "all" mode, ExForm submits unmodified fields from other sections too.
  // Prefer whichever source mode was just enabled relative to existingCert.
  const wasLocalCa = existingCert?.local_ca === true;
  const wasAcme = hasNonEmptyString(existingCert?.acme);
  const wasCustomPem =
    hasNonEmptyString(existingCert?.tls_cert) ||
    hasNonEmptyString(existingCert?.tls_key);

  const turnedOnLocalCa = hasLocalCa && !wasLocalCa;
  const turnedOnAcme = hasAcme && !wasAcme;
  const turnedOnCustomPem = hasCustomPem && !wasCustomPem;

  if (turnedOnLocalCa && !turnedOnAcme && !turnedOnCustomPem) {
    return "local_ca";
  }
  if (turnedOnAcme && !turnedOnLocalCa && !turnedOnCustomPem) {
    return "acme";
  }
  if (turnedOnCustomPem && !turnedOnLocalCa && !turnedOnAcme) {
    return "custom";
  }

  if (hasLocalCa) {
    return "local_ca";
  }
  if (hasAcme) {
    return "acme";
  }
  return "custom";
}

export function normalizeCertificateSaveData(
  existingCert: CertificateFormLike | undefined,
  formValue: Record<string, unknown>,
  sourceFilter: CertSourceFilter,
): Record<string, unknown> {
  const data: Record<string, unknown> = {
    ...((existingCert as Record<string, unknown> | undefined) ?? {}),
    ...formValue,
  };

  const mode = resolveCertificateSaveMode(existingCert, data, sourceFilter);
  const keysToClear = mode ? getCertConflictKeys(mode) : [];

  for (const key of keysToClear) {
    delete data[key];
  }

  for (const key of Object.keys(data)) {
    const value = data[key];
    if (
      value === undefined ||
      value === null ||
      (typeof value === "string" && value === "") ||
      (Array.isArray(value) && value.length === 0)
    ) {
      delete data[key];
    }
  }

  return data;
}
