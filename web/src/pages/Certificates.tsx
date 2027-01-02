import { LoadingPage } from "@/components/loading";
import { useI18n } from "@/i18n";
import request from "@/helpers/request";
import useBasicState from "@/states/basic";
import useConfigState, { Certificate } from "@/states/config";
import { ExForm, ExFormItem, type ExFormHandle } from "@/components/ex-form";
import { CertPreflightPanel } from "@/components/cert-preflight-panel";
import {
  buildCertificatePreflightPayload,
  type CertPreflightResponse,
} from "@/helpers/cert-preflight";
import { triggerPemDownload } from "@/helpers/local-ca";
import { fetchLocalCaCertificate } from "@/helpers/local-ca-api";
import { z } from "zod";
import {
  ExFormItemCategory,
  newStringOptions,
  newBooleanOptions,
} from "@/constants";
import {
  copyToClipboard,
  daysUntil,
  formatError,
  newZodNumber,
} from "@/helpers/util";
import {
  type CertSourceFilter,
  detectCertSourceFilter,
  getCertConflictKeys,
  normalizeCertificateSaveData,
} from "@/helpers/certificate-form";
import { findCertificateMatchedDomains } from "@/helpers/config-relations";
import { cn } from "@/lib/utils";
import { useSearchParams } from "react-router-dom";
import { useShallow } from "zustand/react/shallow";
import History from "@/pages/History";
import { EntityBadge } from "@/components/config-entity-badge";
import { PageShell } from "@/components/page-shell";
import {
  ConfigEntityList,
  EntityText,
  type ConfigEntityColumn,
} from "@/components/config-entity-list";
import { ConfigEntitySummary } from "@/components/config-entity-summary";
import { sortIntoSections } from "@/components/ex-form-sections";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { CERTIFICATES } from "@/routers";
import {
  AlertTriangle,
  Check,
  ClipboardCopy,
  Download,
  LoaderCircle,
} from "lucide-react";
import React from "react";
import { toast } from "sonner";

function LocalCaDownloadAction() {
  const certificateI18n = useI18n("certificate");
  const rootI18n = useI18n();
  const [loading, setLoading] = React.useState(false);
  const [open, setOpen] = React.useState(false);
  const [instructions, setInstructions] = React.useState("");
  const [pem, setPem] = React.useState("");

  const handleDownload = async () => {
    if (loading) {
      return;
    }
    setLoading(true);
    try {
      const data = await fetchLocalCaCertificate();
      setPem(data.pem);
      setInstructions(data.instructions);
      triggerPemDownload(data.pem, "pingap-local-root-ca.pem");
      setOpen(true);
    } catch (err) {
      toast.error(certificateI18n("localCaDownloadFail"), {
        description: formatError(err),
      });
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <Button
        type="button"
        variant="outline"
        size="sm"
        className="cursor-pointer gap-1.5"
        disabled={loading}
        onClick={handleDownload}
      >
        {loading ? (
          <LoaderCircle className="size-3.5 animate-spin" />
        ) : (
          <Download className="size-3.5" />
        )}
        <span>{certificateI18n("downloadLocalCa")}</span>
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="flex max-h-[85dvh] flex-col gap-0 overflow-hidden p-0 sm:max-w-xl">
          <DialogHeader className="shrink-0 border-b border-border bg-surface-subtle px-5 py-4 pr-12 text-left">
            <DialogTitle>{certificateI18n("localCaDialogTitle")}</DialogTitle>
            <DialogDescription>
              {certificateI18n("localCaDialogDesc")}
            </DialogDescription>
          </DialogHeader>
          <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-5 py-4">
            <pre className="machine rounded-md border border-border bg-muted/40 p-3 text-xs whitespace-pre-wrap break-all text-foreground">
              {instructions}
            </pre>
          </div>
          <DialogFooter className="shrink-0 border-t border-border px-5 py-3">
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="cursor-pointer gap-1.5"
              onClick={() => {
                if (pem) {
                  triggerPemDownload(pem, "pingap-local-root-ca.pem");
                }
              }}
            >
              <Download className="size-3.5" />
              <span>{certificateI18n("downloadLocalCa")}</span>
            </Button>
            <Button
              type="button"
              size="sm"
              className="cursor-pointer gap-1.5"
              onClick={async () => {
                const ok = await copyToClipboard(instructions);
                if (ok) {
                  toast.success(rootI18n("header.copied"));
                } else {
                  toast.error(rootI18n("copyConfigFail"));
                }
              }}
            >
              <ClipboardCopy className="size-3.5" />
              <span>{rootI18n("header.copy")}</span>
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

function getCertificateConfig(
  name: string,
  certificates?: Record<string, Certificate>,
) {
  if (!certificates) {
    return {} as Certificate;
  }
  return (certificates[name] || {}) as Certificate;
}

/**
 * Expand trailing partial-row items within each section so a following
 * full-width field or section boundary leaves no orphan gap in the 6-col grid.
 */
function balanceGridSpans(list: ExFormItem[]): ExFormItem[] {
  const result = list.map((item) => ({ ...item }));
  let rowFill = 0;
  let currentSection: string | undefined;

  const widenPreviousToFillRow = (idx: number) => {
    if (rowFill > 0 && idx > 0) {
      const prevSpan = result[idx - 1].span || 6;
      result[idx - 1].span = Math.min(6, prevSpan + (6 - rowFill));
    }
  };

  for (let i = 0; i < result.length; i += 1) {
    const item = result[i];
    const span = item.span || 6;

    if (item.section && item.section !== currentSection) {
      widenPreviousToFillRow(i);
      currentSection = item.section;
      rowFill = 0;
    }

    if (rowFill > 0 && rowFill + span > 6) {
      widenPreviousToFillRow(i);
      rowFill = 0;
    }

    rowFill += span;
    if (rowFill >= 6) {
      rowFill = 0;
    }
  }

  widenPreviousToFillRow(result.length);
  return result;
}

const CERT_COMMON_KEYS = new Set(["name", "domains", "is_default", "remark"]);
const CERT_ACME_KEYS = new Set([
  "acme",
  "dns_challenge",
  "tls_alpn_challenge",
  "dns_provider",
  "dns_service_url",
  "is_ca",
  "buffer_days",
  "acme_directory",
  "acme_ca",
  "acme_eab_kid",
  "acme_eab_hmac",
  "acme_contact",
  "acme_key_type",
  "ocsp_stapling",
]);
const CERT_LOCAL_CA_KEYS = new Set(["local_ca", "is_ca", "buffer_days"]);
const CERT_CUSTOM_KEYS = new Set([
  "tls_cert",
  "tls_key",
  "is_ca",
  "ocsp_stapling",
]);
const CERT_CLIENT_TLS_KEYS = new Set([
  "tls_client_auth",
  "tls_client_ca",
  "tls_client_crl",
]);

function formatExpiry(notAfter: number) {
  const date = new Date(notAfter * 1000);
  const pad = (n: number) => n.toString().padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

type CertificateI18nFn = (
  key: string,
  options?: Record<string, unknown>,
) => string;

function getExpiryStatus(notAfter: number, certificateI18n: CertificateI18nFn) {
  const days = daysUntil(notAfter);
  if (days < 0) {
    return {
      text: certificateI18n("statusExpired", { days: Math.abs(days) }),
      tone: "destructive" as const,
    };
  }
  if (days === 0) {
    return {
      text: certificateI18n("statusExpiresToday"),
      tone: "destructive" as const,
    };
  }
  if (days <= 7) {
    return {
      text: certificateI18n("statusExpiring", { days }),
      tone: "destructive" as const,
    };
  }
  if (days <= 30) {
    return {
      text: certificateI18n("statusExpiring", { days }),
      tone: "warn" as const,
    };
  }
  return {
    text: certificateI18n("statusValid", { days }),
    tone: "ok" as const,
  };
}

function renderExpiryStatus(
  notAfter: number,
  certificateI18n: CertificateI18nFn,
) {
  const { text, tone } = getExpiryStatus(notAfter, certificateI18n);
  return (
    <span
      className={cn(
        "figure inline-flex shrink-0 items-center rounded-full px-2 py-0.5 text-[11px] font-medium",
        tone === "destructive" && "bg-destructive/10 text-destructive",
        tone === "warn" && "bg-warn/12 text-warn",
        tone === "ok" && "bg-ok/12 text-ok",
      )}
    >
      {text}
    </span>
  );
}

export default function Certificates() {
  const certificateI18n = useI18n("certificate");
  const i18n = useI18n();
  const [searchParams, setSearchParams] = useSearchParams();

  const [
    config,
    initialized,
    update,
    remove,
    version,
    infos,
    certificateInfosInitialized,
    getCertificateInfos,
  ] = useConfigState(
    useShallow((state) => [
      state.data,
      state.initialized,
      state.update,
      state.remove,
      state.version,
      state.certificateInfos,
      state.certificateInfosInitialized,
      state.getCertificateInfos,
    ]),
  );
  const [infosFetchSettled, setInfosFetchSettled] = React.useState(false);
  React.useEffect(() => {
    if (!initialized) {
      return;
    }
    let active = true;
    getCertificateInfos()
      .catch(() => undefined)
      .finally(() => {
        if (active) {
          setInfosFetchSettled(true);
        }
      });
    return () => {
      active = false;
    };
  }, [initialized, getCertificateInfos, version]);

  const [basicInfo, basicInitialized] = useBasicState(
    useShallow((state) => [state.data, state.initialized]),
  );
  const rustlsBackend = basicInfo.features.includes("rustls");

  const newCertificate = "*";
  const certificates = Object.keys(config.certificates || {});
  certificates.sort();
  // No `name` in the url means the category overview, `*` means the create form.
  const currentCertificate = searchParams.get("name") || "";

  const certFormKey = `${currentCertificate}-${version}`;
  const exFormRef = React.useRef<ExFormHandle | null>(null);
  const [sourceFilterState, setSourceFilterState] = React.useState<{
    formKey: string;
    filter: CertSourceFilter;
  } | null>(null);
  const [patchState, setPatchState] = React.useState<{
    formKey: string;
    patch: Record<string, unknown>;
  }>({ formKey: certFormKey, patch: {} });
  const livePatch = React.useMemo(
    () => (patchState.formKey === certFormKey ? patchState.patch : {}),
    [patchState, certFormKey],
  );
  const [preflightLoading, setPreflightLoading] = React.useState(false);
  const [preflightState, setPreflightState] = React.useState<{
    formKey: string;
    result: CertPreflightResponse | null;
    error: string;
  }>({ formKey: certFormKey, result: null, error: "" });
  const activePreflightResult =
    preflightState.formKey === certFormKey ? preflightState.result : null;
  const activePreflightError =
    preflightState.formKey === certFormKey ? preflightState.error : "";

  if (!initialized || !basicInitialized) {
    return <LoadingPage />;
  }

  if (!currentCertificate) {
    const values = config.certificates || {};
    const infosPending =
      !certificateInfosInitialized &&
      !infosFetchSettled &&
      certificates.length > 0;
    const hasDomains = certificates.some((name) =>
      Boolean(values[name]?.domains || infos[name]?.domains?.length),
    );
    const hasIssuer =
      infosPending ||
      certificates.some((name) =>
        Boolean(infos[name]?.issuer_cn || infos[name]?.issuer),
      );
    const hasAcme = certificates.some((name) => Boolean(values[name]?.acme));
    const hasExpiry =
      infosPending ||
      certificates.some((name) => Boolean(infos[name]?.not_after));
    const hasLocalCa = certificates.some((name) =>
      Boolean(values[name]?.local_ca),
    );
    const columns: ConfigEntityColumn<Certificate>[] = [];
    if (hasDomains) {
      columns.push({
        key: "domains",
        label: certificateI18n("domains"),
        render: (value, name) => (
          <EntityText
            value={value?.domains || infos[name]?.domains?.join(", ")}
          />
        ),
      });
    }
    if (hasIssuer) {
      columns.push({
        key: "issuer",
        label: certificateI18n("issuer"),
        render: (_value, name) => {
          const info = infos[name];
          const label = info?.issuer_cn || info?.issuer;
          if (!label) {
            return infosPending ? (
              <LoaderCircle className="inline size-3.5 animate-spin text-muted-foreground align-middle" />
            ) : (
              <EntityText />
            );
          }
          return <span title={info?.issuer}>{label}</span>;
        },
      });
    }
    if (hasExpiry) {
      columns.push({
        key: "expires",
        label: certificateI18n("expires"),
        render: (_value, name) => {
          const info = infos[name];
          const notAfter = info?.not_after;
          if (!notAfter) {
            return infosPending ? (
              <LoaderCircle className="inline size-3.5 animate-spin text-muted-foreground align-middle" />
            ) : (
              <EntityText />
            );
          }
          return (
            <div className="flex items-center gap-1.5">
              <span>{formatExpiry(notAfter)}</span>
              {renderExpiryStatus(notAfter, certificateI18n)}
              {info?.ocsp_stapled ? (
                <span
                  title={certificateI18n("ocspStapled")}
                  className="inline-flex shrink-0 items-center rounded-full bg-ok/12 px-2 py-0.5 text-[11px] font-medium text-ok"
                >
                  OCSP
                </span>
              ) : info?.ocsp_stapling ? (
                <span
                  title={certificateI18n("ocspEnabled")}
                  className="inline-flex shrink-0 items-center rounded-full bg-muted px-2 py-0.5 text-[11px] font-medium text-muted-foreground"
                >
                  OCSP
                </span>
              ) : null}
            </div>
          );
        },
      });
    }
    if (hasAcme) {
      columns.push({
        key: "acme",
        label: certificateI18n("acme"),
        render: (value) => <EntityText value={value?.acme} />,
      });
    }
    columns.push({
      key: "isDefault",
      label: certificateI18n("isDefault"),
      render: (value) =>
        value?.is_default ? (
          <Check className="size-4 text-primary" />
        ) : (
          <EntityText />
        ),
    });
    return (
      <ConfigEntityList<Certificate>
        title={certificateI18n("title")}
        summary={certificateI18n("summary", { count: certificates.length })}
        nameLabel={certificateI18n("name")}
        addLabel={certificateI18n("add")}
        emptyText={certificateI18n("empty")}
        basePath={CERTIFICATES}
        newValue={newCertificate}
        names={certificates}
        values={values}
        columns={columns}
        publicActions={hasLocalCa ? <LocalCaDownloadAction /> : undefined}
      />
    );
  }

  const handleSelectCertificate = (name: string) => {
    const wasCreate = currentCertificate === newCertificate;
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.set("name", name);
        return next;
      },
      wasCreate ? { replace: true } : undefined,
    );
  };

  const backToList = () => {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.delete("name");
        return next;
      },
      { replace: true },
    );
  };

  const certificateConfig = getCertificateConfig(
    currentCertificate,
    config.certificates,
  );
  const countLines = (value: string) => {
    const count = value.split("\n").length;
    return Math.min(Math.max(3, count), 8);
  };

  const sec = {
    basic: certificateI18n("sectionBasic"),
    pem: certificateI18n("sectionPem"),
    clientTls: certificateI18n("sectionClientTls"),
  };

  const items: ExFormItem[] = [
    {
      name: "domains",
      section: sec.basic,
      label: certificateI18n("domains"),
      placeholder: certificateI18n("domainsPlaceholder"),
      defaultValue: certificateConfig.domains,
      span: 6,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "acme",
      section: sec.basic,
      label: certificateI18n("acme"),
      placeholder: "",
      defaultValue: certificateConfig.acme,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newStringOptions(["lets_encrypt"], true, true),
    },
    {
      name: "is_default",
      section: sec.basic,
      label: certificateI18n("isDefault"),
      placeholder: "",
      defaultValue: certificateConfig.is_default,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "dns_challenge",
      section: sec.basic,
      label: certificateI18n("dnsChallenge"),
      placeholder: "",
      defaultValue: certificateConfig.dns_challenge,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "tls_alpn_challenge",
      section: sec.basic,
      label: certificateI18n("tlsAlpnChallenge"),
      placeholder: "",
      tips: certificateI18n("tlsAlpnChallengeTips"),
      defaultValue: certificateConfig.tls_alpn_challenge,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "dns_provider",
      section: sec.basic,
      label: certificateI18n("dnsProvider"),
      placeholder: "",
      tips: certificateI18n("dnsProviderTips"),
      // Unset selects the "Unset" option, whose empty value is dropped on
      // save, instead of writing dns_provider = "manual" into every
      // certificate that never chose a provider.
      defaultValue: certificateConfig.dns_provider || "",
      span: 3,
      category: ExFormItemCategory.SELECT,
      options: newStringOptions(
        ["manual", "ali", "cf", "huawei", "tencent", "webhook"],
        true,
        true,
      ),
    },
    {
      name: "dns_service_url",
      section: sec.basic,
      label: certificateI18n("dnsServiceUrl"),
      placeholder: certificateI18n("dnsServiceUrlPlaceholder"),
      defaultValue: certificateConfig.dns_service_url,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "is_ca",
      section: sec.basic,
      label: certificateI18n("isCa"),
      placeholder: "",
      defaultValue: certificateConfig.is_ca,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "buffer_days",
      section: sec.basic,
      label: certificateI18n("bufferDays"),
      placeholder: certificateI18n("bufferDaysPlaceholder"),
      defaultValue: certificateConfig.buffer_days,
      span: 3,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "acme_directory",
      section: sec.basic,
      label: certificateI18n("acmeDirectory"),
      placeholder: certificateI18n("acmeDirectoryPlaceholder"),
      tips: certificateI18n("acmeDirectoryTips"),
      defaultValue: certificateConfig.acme_directory || "",
      span: 3,
      category: ExFormItemCategory.INPUT_SELECT,
      options: [
        {
          label: i18n("optionUnset"),
          option: "none",
          value: "",
        },
        {
          label: "Let's Encrypt Production",
          option: "https://acme-v02.api.letsencrypt.org/directory",
          value: "https://acme-v02.api.letsencrypt.org/directory",
        },
        {
          label: "Let's Encrypt Staging",
          option: "https://acme-staging-v02.api.letsencrypt.org/directory",
          value: "https://acme-staging-v02.api.letsencrypt.org/directory",
        },
      ],
    },
    {
      name: "acme_ca",
      section: sec.basic,
      label: certificateI18n("acmeCa"),
      placeholder: certificateI18n("acmeCaPlaceholder"),
      tips: certificateI18n("acmeCaTips"),
      defaultValue: certificateConfig.acme_ca,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "acme_eab_kid",
      section: sec.basic,
      label: certificateI18n("acmeEabKid"),
      placeholder: certificateI18n("acmeEabKidPlaceholder"),
      tips: certificateI18n("acmeEabTips"),
      defaultValue: certificateConfig.acme_eab_kid,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "acme_eab_hmac",
      section: sec.basic,
      label: certificateI18n("acmeEabHmac"),
      placeholder: certificateI18n("acmeEabHmacPlaceholder"),
      defaultValue: certificateConfig.acme_eab_hmac,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "acme_contact",
      section: sec.basic,
      label: certificateI18n("acmeContact"),
      placeholder: certificateI18n("acmeContactPlaceholder"),
      defaultValue: certificateConfig.acme_contact,
      span: 3,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "acme_key_type",
      section: sec.basic,
      label: certificateI18n("acmeKeyType"),
      placeholder: "",
      tips: certificateI18n("acmeKeyTypeTips"),
      // Unset stays unset: an ECDSA key is what is made then.
      defaultValue: certificateConfig.acme_key_type || "",
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newStringOptions(["ecdsa", "rsa"], true, true),
    },
    {
      name: "local_ca",
      section: sec.basic,
      label: certificateI18n("localCa"),
      placeholder: "",
      tips: certificateI18n("localCaTips"),
      defaultValue: certificateConfig.local_ca,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "ocsp_stapling",
      section: sec.basic,
      label: certificateI18n("ocspStapling"),
      placeholder: "",
      tips: certificateI18n("ocspStaplingTips"),
      defaultValue: certificateConfig.ocsp_stapling,
      span: 3,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "remark",
      section: sec.basic,
      label: certificateI18n("remark"),
      placeholder: "",
      defaultValue: certificateConfig.remark,
      span: 6,
      category: ExFormItemCategory.TEXTAREA,
    },
    {
      name: "tls_cert",
      section: sec.pem,
      label: certificateI18n("tlsCert"),
      placeholder: certificateI18n("tlsCertPlaceholder"),
      defaultValue: certificateConfig.tls_cert,
      span: 6,
      category: ExFormItemCategory.TEXTAREA,
      rows: countLines(certificateConfig.tls_cert || ""),
      nullAsEmpty: true,
    },
    {
      name: "tls_key",
      section: sec.pem,
      label: certificateI18n("tlsKey"),
      placeholder: certificateI18n("tlsKeyPlaceholder"),
      defaultValue: certificateConfig.tls_key,
      span: 6,
      category: ExFormItemCategory.TEXTAREA,
      rows: countLines(certificateConfig.tls_key || ""),
      nullAsEmpty: true,
    },
    {
      name: "tls_client_auth",
      section: sec.clientTls,
      label: certificateI18n("tlsClientAuth"),
      placeholder: i18n("optionUnset"),
      defaultValue: certificateConfig.tls_client_auth || "",
      span: 6,
      category: ExFormItemCategory.SELECT,
      options: [
        { label: i18n("optionUnset"), option: "unset", value: "" },
        { label: "require", option: "require", value: "require" },
        { label: "optional", option: "optional", value: "optional" },
        { label: "none", option: "none", value: "none" },
      ],
      readOnly: rustlsBackend && !certificateConfig.tls_client_auth,
      tips: rustlsBackend
        ? certificateI18n("tlsClientRustlsTips")
        : certificateI18n("tlsClientAuthTips"),
    },
    {
      name: "tls_client_ca",
      section: sec.clientTls,
      label: certificateI18n("tlsClientCa"),
      placeholder: certificateI18n("tlsClientCaPlaceholder"),
      defaultValue: certificateConfig.tls_client_ca,
      span: 6,
      category: ExFormItemCategory.TEXTAREA,
      rows: countLines(certificateConfig.tls_client_ca || ""),
      nullAsEmpty: true,
      readOnly: rustlsBackend && !certificateConfig.tls_client_ca,
      tips: rustlsBackend
        ? certificateI18n("tlsClientRustlsTips")
        : certificateI18n("tlsClientCaTips"),
    },
    {
      name: "tls_client_crl",
      section: sec.clientTls,
      label: certificateI18n("tlsClientCrl"),
      placeholder: certificateI18n("tlsClientCrlPlaceholder"),
      defaultValue: certificateConfig.tls_client_crl,
      span: 6,
      category: ExFormItemCategory.TEXTAREA,
      rows: countLines(certificateConfig.tls_client_crl || ""),
      nullAsEmpty: true,
      readOnly: rustlsBackend && !certificateConfig.tls_client_crl,
      tips: rustlsBackend
        ? certificateI18n("tlsClientRustlsTips")
        : certificateI18n("tlsClientCrlTips"),
    },
  ];

  if (currentCertificate === newCertificate) {
    items.unshift({
      name: "name",
      section: sec.basic,
      label: certificateI18n("name"),
      placeholder: certificateI18n("namePlaceholder"),
      defaultValue: "",
      span: 6,
      category: ExFormItemCategory.TEXT,
    });
  }

  const allDefaultShow = sortIntoSections(
    items,
    [sec.basic, sec.pem, sec.clientTls],
    [sec.basic, sec.pem],
  );

  const initialSourceFilter =
    currentCertificate === newCertificate
      ? "all"
      : detectCertSourceFilter(certificateConfig);
  const sourceFilter =
    sourceFilterState && sourceFilterState.formKey === certFormKey
      ? sourceFilterState.filter
      : initialSourceFilter;

  const visibleItems = balanceGridSpans(
    sourceFilter === "all"
      ? items
      : items.filter((item) => {
          if (
            CERT_COMMON_KEYS.has(item.name) ||
            CERT_CLIENT_TLS_KEYS.has(item.name)
          ) {
            return true;
          }
          if (sourceFilter === "acme") {
            return CERT_ACME_KEYS.has(item.name);
          }
          if (sourceFilter === "local_ca") {
            return CERT_LOCAL_CA_KEYS.has(item.name);
          }
          return CERT_CUSTOM_KEYS.has(item.name);
        }),
  );

  const defaultShow =
    initialSourceFilter === "all" && sourceFilter === "all"
      ? allDefaultShow
      : 0;

  const schema = z.object({
    ...(currentCertificate === newCertificate
      ? {
          name: z
            .string()
            .trim()
            .min(1, {
              error: () =>
                i18n("nameRequired", { defaultValue: "Name is required" }),
            }),
        }
      : {}),
    buffer_days: newZodNumber().optional(),
  });
  const onRemove = async () => {
    return remove("certificate", currentCertificate).then(() => {
      backToList();
    });
  };

  const info = infos[currentCertificate];
  const detailInfoPending =
    !certificateInfosInitialized && !infosFetchSettled && !info;
  const matchedDomains =
    currentCertificate !== newCertificate
      ? findCertificateMatchedDomains(config, currentCertificate)
      : [];
  const liveCert: Certificate = {
    ...certificateConfig,
    ...(livePatch as Partial<Certificate>),
  };
  const showPreflightPanel =
    liveCert.acme === "lets_encrypt" ||
    Boolean(activePreflightResult) ||
    Boolean(activePreflightError);

  const handleRunPreflight = async () => {
    if (preflightLoading) {
      return;
    }
    setPreflightLoading(true);
    const payload = buildCertificatePreflightPayload({
      domains: liveCert.domains,
      dns_challenge: liveCert.dns_challenge,
      tls_alpn_challenge: liveCert.tls_alpn_challenge,
      dns_provider: liveCert.dns_provider,
      dns_service_url: liveCert.dns_service_url,
    });
    try {
      const { data } = await request.post<CertPreflightResponse>(
        "/certificates/preflight",
        payload,
      );
      setPreflightState({
        formKey: certFormKey,
        result: data,
        error: "",
      });
    } catch (err) {
      const msg = formatError(err);
      setPreflightState({
        formKey: certFormKey,
        result: null,
        error: msg,
      });
      toast.error(certificateI18n("preflightRequestFail"), {
        description: msg,
      });
    } finally {
      setPreflightLoading(false);
    }
  };

  const buildConflictResetValues = (nextFilter: CertSourceFilter) => {
    const conflictKeys = getCertConflictKeys(nextFilter);
    const resetValues: Record<string, unknown> = {};
    for (const key of conflictKeys) {
      if (Object.prototype.hasOwnProperty.call(livePatch, key)) {
        const item = items.find((entry) => entry.name === key);
        resetValues[key] = item ? item.defaultValue : undefined;
      }
    }
    return resetValues;
  };

  const handleSourceFilterChange = (nextFilter: CertSourceFilter) => {
    if (nextFilter === sourceFilter) {
      return;
    }
    if (!basicInfo.read_only) {
      const resetValues = buildConflictResetValues(nextFilter);
      if (Object.keys(resetValues).length > 0) {
        exFormRef.current?.applyValues(resetValues);
      }
    }
    setSourceFilterState({ formKey: certFormKey, filter: nextFilter });
  };

  const handleSwitchToLocalCa = () => {
    if (basicInfo.read_only) {
      return;
    }
    const resetValues = buildConflictResetValues("local_ca");
    exFormRef.current?.applyValues({
      ...resetValues,
      acme: "",
      dns_challenge: null,
      tls_alpn_challenge: null,
      local_ca: true,
    });
    setSourceFilterState({ formKey: certFormKey, filter: "local_ca" });
    toast.success(certificateI18n("preflightSwitchedLocalCa"));
  };

  const serverEntries = Object.values(config.servers || {});
  const streamEntries = Object.values(config.streams || {});
  const hasAnyListeners = serverEntries.length > 0 || streamEntries.length > 0;
  const anyGlobalCert =
    serverEntries.some((s) => s?.global_certificates) ||
    streamEntries.some((s) => s?.global_certificates);
  const showNoGlobalCertWarning = hasAnyListeners && !anyGlobalCert;

  return (
    <PageShell
      title={certificateI18n("title")}
      description={certificateI18n("description")}
      width="narrow"
      backTo={CERTIFICATES}
      backLabel={i18n("backToList")}
      badge={
        <EntityBadge
          name={currentCertificate}
          isNew={currentCertificate === newCertificate}
        />
      }
      actions={
        currentCertificate !== newCertificate ? (
          <div className="flex items-center gap-2">
            {certificateConfig.local_ca && <LocalCaDownloadAction />}
            <History
              category="certificate"
              name={currentCertificate}
              onRestore={async (data) => {
                await update("certificate", currentCertificate, data);
              }}
            />
          </div>
        ) : undefined
      }
    >
      {currentCertificate !== newCertificate && (
        <ConfigEntitySummary
          fields={[
            {
              label: certificateI18n("domains"),
              value: certificateConfig.domains || undefined,
              mono: true,
            },
            {
              label: i18n("certMatchedDomains", {
                defaultValue: "Matched Domains",
              }),
              value:
                matchedDomains.length > 0
                  ? matchedDomains.join(", ")
                  : undefined,
              mono: true,
            },
            {
              label: certificateI18n("sanDomains"),
              value: info?.domains?.length
                ? info.domains.join(", ")
                : undefined,
              mono: true,
            },
            {
              label: certificateI18n("issuer"),
              value:
                info?.issuer_cn || info?.issuer ? (
                  <span title={info.issuer}>
                    {info.issuer_cn || info.issuer}
                  </span>
                ) : detailInfoPending ? (
                  <LoaderCircle className="inline size-3.5 animate-spin text-muted-foreground align-middle" />
                ) : undefined,
            },
            {
              label: certificateI18n("validFrom"),
              value: info?.not_before
                ? formatExpiry(info.not_before)
                : undefined,
              mono: true,
            },
            {
              label: certificateI18n("expires"),
              value: info?.not_after ? (
                `${formatExpiry(info.not_after)} (${getExpiryStatus(info.not_after, certificateI18n).text})`
              ) : detailInfoPending ? (
                <LoaderCircle className="inline size-3.5 animate-spin text-muted-foreground align-middle" />
              ) : undefined,
              mono: true,
            },
            {
              label: certificateI18n("ocspStapling"),
              value: info?.ocsp_stapled
                ? certificateI18n("ocspStapled")
                : info?.ocsp_stapling
                  ? certificateI18n("ocspEnabled")
                  : undefined,
            },
            {
              label: certificateI18n("chainCerts"),
              value: info?.chain_count
                ? certificateI18n("chainCount", { count: info.chain_count })
                : undefined,
            },
            {
              label: certificateI18n("acme"),
              value: certificateConfig.acme || undefined,
            },
            {
              label: certificateI18n("isDefault"),
              value: certificateConfig.is_default
                ? certificateI18n("yes")
                : undefined,
            },
            {
              label: certificateI18n("tlsCert"),
              value: certificateConfig.tls_cert
                ? certificateI18n("pemConfigured")
                : undefined,
            },
            {
              label: certificateI18n("tlsClientAuth"),
              value:
                certificateConfig.tls_client_auth ||
                (certificateConfig.tls_client_ca ? "require" : undefined),
              mono: true,
            },
          ]}
        />
      )}
      {showNoGlobalCertWarning && (
        <div
          role="status"
          className="mb-4 flex items-start gap-2.5 rounded-lg border border-warn/35 bg-warn/[0.08] px-3.5 py-2.5 text-xs text-foreground"
        >
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
          <span>{certificateI18n("noGlobalCertificatesWarning")}</span>
        </div>
      )}
      {showPreflightPanel && (
        <div className="mb-4">
          <CertPreflightPanel
            result={activePreflightResult}
            error={activePreflightError}
            loading={preflightLoading}
            onRunCheck={() => void handleRunPreflight()}
            recommendLocalCaActions={
              !basicInfo.read_only &&
              liveCert.acme === "lets_encrypt" &&
              !liveCert.local_ca ? (
                <Button
                  type="button"
                  size="sm"
                  className="h-7 cursor-pointer text-xs"
                  onClick={handleSwitchToLocalCa}
                >
                  {certificateI18n("preflightSwitchLocalCa")}
                </Button>
              ) : undefined
            }
          />
        </div>
      )}
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div
          role="group"
          className="inline-flex flex-wrap items-center gap-0.5 rounded-lg border border-border bg-muted/75 p-[3px] dark:bg-input-surface"
        >
          {(
            [
              [
                "all",
                i18n("certSourceFilterAll", { defaultValue: "All Fields" }),
              ],
              [
                "acme",
                i18n("certSourceFilterAcme", { defaultValue: "ACME Auto" }),
              ],
              [
                "local_ca",
                i18n("certSourceFilterLocalCa", {
                  defaultValue: "Local Dev CA",
                }),
              ],
              [
                "custom",
                i18n("certSourceFilterCustom", { defaultValue: "Custom PEM" }),
              ],
            ] as const
          ).map(([value, label]) => {
            const active = sourceFilter === value;
            return (
              <button
                key={value}
                type="button"
                aria-pressed={active}
                onClick={() => handleSourceFilterChange(value)}
                className={cn(
                  "cursor-pointer rounded-md px-2.5 py-1 text-xs font-medium transition-[color,background-color,box-shadow,transform] duration-150 ease-out active:scale-[0.98]",
                  active
                    ? "bg-card text-foreground shadow-2xs dark:bg-surface-subtle"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                {label}
              </button>
            );
          })}
        </div>
      </div>
      <ExForm
        formRef={exFormRef}
        category="certificate"
        key={certFormKey}
        items={visibleItems}
        schema={schema}
        defaultShow={defaultShow}
        onValueChange={(nextPatch) => {
          setPatchState({ formKey: certFormKey, patch: nextPatch });
        }}
        onRemove={currentCertificate === newCertificate ? undefined : onRemove}
        onSave={async (value) => {
          const isCreate = currentCertificate === newCertificate;
          const name = isCreate
            ? String(value["name"] || "").trim()
            : currentCertificate;
          // The form only carries the fields it shows, and the server replaces
          // the whole entry with what it receives. Start from the loaded entry
          // so fields the form has no item for survive a save, while stripping
          // mutually exclusive source fields so switching between ACME, Local CA,
          // and Custom PEM never leaves stale hidden fields behind.
          const data = normalizeCertificateSaveData(
            isCreate
              ? undefined
              : (config.certificates || {})[currentCertificate],
            value,
            sourceFilter,
          );
          if (isCreate) {
            delete data.name;
          }
          await update("certificate", name, data);
          handleSelectCertificate(name);
        }}
      />
    </PageShell>
  );
}
