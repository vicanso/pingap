import React from "react";
import { LoaderCircle, Send } from "lucide-react";
import { toast } from "sonner";
import { LoadingPage } from "@/components/loading";
import useConfigState from "@/states/config";
import { ExForm, ExFormItem } from "@/components/ex-form";
import { z } from "zod";
import { useI18n } from "@/i18n";
import {
  ExFormItemCategory,
  newStringOptions,
  newBooleanOptions,
} from "@/constants";
import request from "@/helpers/request";
import {
  formatError,
  newZodBytes,
  newZodDuration,
  newZodNumber,
  parseDurationSeconds,
} from "@/helpers/util";
import useBasicState from "@/states/basic";
import { useShallow } from "zustand/react/shallow";
import History from "@/pages/History";
import { PageShell } from "@/components/page-shell";
import { Button } from "@/components/ui/button";

export default function Basic() {
  const basicI18n = useI18n("basic");
  const [basicInfo] = useBasicState(useShallow((state) => [state.data]));
  const [config, initialized, update, version] = useConfigState(
    useShallow((state) => [
      state.data,
      state.initialized,
      state.update,
      state.version,
    ]),
  );
  const [testingNotify, setTestingNotify] = React.useState(false);
  const [patchState, setPatchState] = React.useState<{
    version: string;
    patch: Record<string, unknown>;
  }>({ version, patch: {} });
  const livePatch = React.useMemo(
    () => (patchState.version === version ? patchState.patch : {}),
    [patchState, version],
  );

  if (!initialized) {
    return <LoadingPage />;
  }
  const basic = config.basic;
  const currentBasic = { ...basic, ...livePatch };

  const sec = {
    core: basicI18n("sectionCore"),
    logging: basicI18n("sectionLogging"),
    process: basicI18n("sectionProcess"),
    notify: basicI18n("sectionNotify"),
    advanced: basicI18n("sectionAdvanced"),
  };

  // Core + Logging shown by default; Process / Notify / Advanced behind "More Settings".
  // The categories of notifications there are.
  const webhookCategories = [
    "abnormal_exit",
    "auto_backup_fail",
    "auto_ban",
    "backend_status",
    "lets_encrypt",
    "diff_config",
    "restart",
    "restart_fail",
    "reload_config",
    "reload_config_fail",
    "tls_validity",
    "parse_certificate_fail",
    "service_discover_fail",
    "upstream_status",
  ].sort();

  const handleSendTestNotification = async () => {
    if (basicInfo.read_only || testingNotify) {
      return;
    }
    const webhookUrl = String(currentBasic.webhook || "").trim();
    if (!webhookUrl) {
      toast.error(basicI18n("testNotifyEmpty"));
      return;
    }
    setTestingNotify(true);
    const toastId = toast.loading(basicI18n("testNotifySending"));
    try {
      await request.post("/notifications/test", {
        webhook: webhookUrl,
        webhook_type: currentBasic.webhook_type ?? undefined,
        webhook_headers: currentBasic.webhook_headers,
        webhook_secret: currentBasic.webhook_secret ?? "",
        webhook_template: currentBasic.webhook_template ?? "",
      });
      toast.success(basicI18n("testNotifySuccess"), { id: toastId });
    } catch (err) {
      toast.error(basicI18n("testNotifyFail"), {
        id: toastId,
        description: formatError(err),
      });
    } finally {
      setTestingNotify(false);
    }
  };
  const items: ExFormItem[] = [
    // ── Core ──────────────────────────────────────────────
    {
      name: "name",
      label: basicI18n("name"),
      placeholder: basicI18n("namePlaceholder"),
      tips: basicI18n("nameTips"),
      defaultValue: basic.name,
      span: 6,
      section: sec.core,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "labels",
      label: basicI18n("labels"),
      placeholder: basicI18n("labelsPlaceholder"),
      tips: basicI18n("labelsTips"),
      defaultValue: basic.labels,
      span: 6,
      section: sec.core,
      category: ExFormItemCategory.KV_LIST,
    },
    {
      name: "threads",
      label: basicI18n("threads"),
      placeholder: basicI18n("threadsPlaceholder"),
      tips: basicI18n("threadsTips"),
      defaultValue: basic.threads,
      span: 3,
      section: sec.core,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "max_blocking_threads",
      label: basicI18n("maxBlockingThreads"),
      placeholder: basicI18n("maxBlockingThreadsPlaceholder"),
      tips: basicI18n("maxBlockingThreadsTips"),
      defaultValue: basic.max_blocking_threads,
      span: 3,
      section: sec.core,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "work_stealing",
      label: basicI18n("workStealing"),
      placeholder: "",
      tips: basicI18n("workStealingTips"),
      defaultValue: basic.work_stealing,
      span: 3,
      section: sec.core,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(true),
    },
    {
      name: "listener_tasks_per_fd",
      label: basicI18n("listenerTasksPerFd"),
      placeholder: basicI18n("listenerTasksPerFdPlaceholder"),
      tips: basicI18n("listenerTasksPerFdTips"),
      defaultValue: basic.listener_tasks_per_fd,
      span: 3,
      section: sec.core,
      category: ExFormItemCategory.NUMBER,
    },
    // Downstream TLS handshake offload: both must be set, or neither.
    {
      name: "downstream_tls_offload_threadpools",
      label: basicI18n("downstreamTlsOffloadThreadpools"),
      placeholder: basicI18n("downstreamTlsOffloadThreadpoolsPlaceholder"),
      tips: basicI18n("downstreamTlsOffloadThreadpoolsTips"),
      defaultValue: basic.downstream_tls_offload_threadpools,
      span: 3,
      section: sec.core,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "downstream_tls_offload_thread_per_pool",
      label: basicI18n("downstreamTlsOffloadThreadPerPool"),
      placeholder: basicI18n("downstreamTlsOffloadThreadPerPoolPlaceholder"),
      tips: basicI18n("downstreamTlsOffloadThreadPerPoolTips"),
      defaultValue: basic.downstream_tls_offload_thread_per_pool,
      span: 3,
      section: sec.core,
      category: ExFormItemCategory.NUMBER,
    },
    // Upstream connect offload: both must be set, or neither.
    {
      name: "upstream_connect_offload_threadpools",
      label: basicI18n("upstreamConnectOffloadThreadpools"),
      placeholder: basicI18n("upstreamConnectOffloadThreadpoolsPlaceholder"),
      tips: basicI18n("upstreamConnectOffloadThreadpoolsTips"),
      defaultValue: basic.upstream_connect_offload_threadpools,
      span: 3,
      section: sec.core,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "upstream_connect_offload_thread_per_pool",
      label: basicI18n("upstreamConnectOffloadThreadPerPool"),
      placeholder: basicI18n("upstreamConnectOffloadThreadPerPoolPlaceholder"),
      tips: basicI18n("upstreamConnectOffloadThreadPerPoolTips"),
      defaultValue: basic.upstream_connect_offload_thread_per_pool,
      span: 3,
      section: sec.core,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "upstream_keepalive_pool_size",
      label: basicI18n("upstreamKeepalivePoolSize"),
      placeholder: basicI18n("upstreamKeepalivePoolSizePlaceholder"),
      tips: basicI18n("upstreamKeepalivePoolSizeTips"),
      defaultValue: basic.upstream_keepalive_pool_size,
      span: 6,
      section: sec.core,
      category: ExFormItemCategory.NUMBER,
    },
    // ── Logging ───────────────────────────────────────────
    {
      name: "log_level",
      label: basicI18n("logLevel"),
      placeholder: basicI18n("logLevelPlaceholder"),
      tips: basicI18n("logLevelTips"),
      defaultValue: basic.log_level,
      span: 3,
      section: sec.logging,
      // INPUT_SELECT, not SELECT: log_level also accepts a tracing filter
      // string (e.g. `info,pingap_proxy=debug`), which the fixed list can't
      // express. The switch toggles to free text; the placeholder's two halves
      // (split on " : ") describe each mode.
      category: ExFormItemCategory.INPUT_SELECT,
      options: newStringOptions(
        ["TRACE", "DEBUG", "INFO", "WARN", "ERROR"],
        false,
        true,
      ),
    },
    {
      name: "log_format_json",
      label: basicI18n("logFormatJson"),
      placeholder: "",
      defaultValue: basic.log_format_json,
      span: 3,
      section: sec.logging,
      category: ExFormItemCategory.RADIOS,
      options: newBooleanOptions(false),
    },
    {
      name: "log_buffered_size",
      label: basicI18n("logBufferedSize"),
      placeholder: basicI18n("logBufferedSizePlaceholder"),
      tips: basicI18n("logBufferedSizeTips"),
      defaultValue: basic.log_buffered_size,
      span: 6,
      section: sec.logging,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "log_compress_algorithm",
      label: basicI18n("logCompressAlgorithm"),
      placeholder: basicI18n("logCompressAlgorithmPlaceholder"),
      defaultValue: basic.log_compress_algorithm,
      span: 3,
      section: sec.logging,
      category: ExFormItemCategory.SELECT,
      options: newStringOptions(["gzip", "zstd"], false, true),
    },
    {
      name: "log_compress_level",
      label: basicI18n("logCompressLevel"),
      placeholder: basicI18n("logCompressLevelPlaceholder"),
      defaultValue: basic.log_compress_level,
      span: 3,
      section: sec.logging,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "log_compress_days_ago",
      label: basicI18n("logCompressDaysAgo"),
      placeholder: basicI18n("logCompressDaysAgoPlaceholder"),
      defaultValue: basic.log_compress_days_ago,
      span: 3,
      section: sec.logging,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "log_compress_time_point_hour",
      label: basicI18n("logCompressTimePointHour"),
      placeholder: basicI18n("logCompressTimePointHourPlaceholder"),
      defaultValue: basic.log_compress_time_point_hour,
      span: 3,
      section: sec.logging,
      category: ExFormItemCategory.NUMBER,
    },
    // ── Process (more settings) ───────────────────────────
    {
      name: "grace_period",
      label: basicI18n("gracePeriod"),
      placeholder: basicI18n("gracePeriodPlaceholder"),
      tips: basicI18n("gracePeriodTips"),
      defaultValue: basic.grace_period,
      span: 3,
      section: sec.process,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "graceful_shutdown_timeout",
      label: basicI18n("gracefulShutdownTimeout"),
      placeholder: basicI18n("gracefulShutdownTimeoutPlaceholder"),
      tips: basicI18n("gracefulShutdownTimeoutTips"),
      defaultValue: basic.graceful_shutdown_timeout,
      span: 3,
      section: sec.process,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "shutdown_drain_delay",
      label: basicI18n("shutdownDrainDelay"),
      placeholder: basicI18n("shutdownDrainDelayPlaceholder"),
      tips: basicI18n("shutdownDrainDelayTips"),
      defaultValue: basic.shutdown_drain_delay,
      span: 3,
      section: sec.process,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "auto_restart_check_interval",
      label: basicI18n("autoRestartCheckInterval"),
      placeholder: basicI18n("autoRestartCheckIntervalPlaceholder"),
      tips: basicI18n("autoRestartCheckIntervalTips"),
      defaultValue: basic.auto_restart_check_interval,
      span: 3,
      section: sec.process,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "pid_file",
      label: basicI18n("pidFile"),
      placeholder: basicI18n("pidFilePlaceholder"),
      defaultValue: basic.pid_file,
      span: 3,
      section: sec.process,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "error_log",
      label: basicI18n("errorLog"),
      placeholder: basicI18n("errorLogPlaceholder"),
      tips: basicI18n("errorLogTips"),
      defaultValue: basic.error_log,
      span: 3,
      section: sec.process,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "upgrade_sock",
      label: basicI18n("upgradeSock"),
      placeholder: basicI18n("upgradeSockPlaceholder"),
      tips: basicI18n("upgradeSockTips"),
      defaultValue: basic.upgrade_sock,
      span: 3,
      section: sec.process,
      category: ExFormItemCategory.TEXT,
    },
    // Restart hand-over: how long --autorestart waits for the replacement to
    // report readiness before abandoning the restart.
    {
      name: "restart_ready_timeout",
      label: basicI18n("restartReadyTimeout"),
      placeholder: basicI18n("restartReadyTimeoutPlaceholder"),
      tips: basicI18n("restartReadyTimeoutTips"),
      defaultValue: basic.restart_ready_timeout,
      span: 3,
      section: sec.process,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "working_directory",
      label: basicI18n("workingDirectory"),
      placeholder: basicI18n("workingDirectoryPlaceholder"),
      tips: basicI18n("workingDirectoryTips"),
      defaultValue: basic.working_directory,
      span: 6,
      section: sec.process,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "user",
      label: basicI18n("user"),
      placeholder: basicI18n("userPlaceholder"),
      defaultValue: basic.user,
      span: 3,
      section: sec.process,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "group",
      label: basicI18n("group"),
      placeholder: basicI18n("groupPlaceholder"),
      defaultValue: basic.group,
      span: 3,
      section: sec.process,
      category: ExFormItemCategory.TEXT,
    },
    // ── Notify ────────────────────────────────────────────
    {
      name: "webhook_type",
      label: basicI18n("webhookType"),
      placeholder: basicI18n("webhookTypePlaceholder"),
      defaultValue: basic.webhook_type,
      span: 3,
      section: sec.notify,
      category: ExFormItemCategory.SELECT,
      options: newStringOptions(
        [
          "normal",
          "wecom",
          "dingtalk",
          "feishu",
          "lark",
          "telegram",
          "bark",
          "slack",
          "discord",
          "serverchan",
          "ntfy",
        ],
        true,
      ),
    },
    {
      name: "webhook_notifications",
      label: basicI18n("webhookNotifications"),
      placeholder: basicI18n("webhookNotificationsPlaceholder"),
      tips: basicI18n("webhookNotificationsTips"),
      // `*` in the configuration is every category: all of them ticked.
      defaultValue: basic.webhook_notifications?.includes("*")
        ? webhookCategories
        : basic.webhook_notifications,
      span: 3,
      section: sec.notify,
      category: ExFormItemCategory.MULTI_SELECT,
      options: newStringOptions(webhookCategories, true),
    },
    {
      name: "webhook",
      label: basicI18n("webhook"),
      placeholder: basicI18n("webhookPlaceholder"),
      tips: basicI18n("webhookTips"),
      defaultValue: basic.webhook,
      span: 6,
      section: sec.notify,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "webhook_batch_window",
      label: basicI18n("webhookBatchWindow"),
      placeholder: basicI18n("webhookBatchWindowPlaceholder"),
      tips: basicI18n("webhookBatchWindowTips"),
      defaultValue: basic.webhook_batch_window,
      span: 3,
      section: sec.notify,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "webhook_batch_max_events",
      label: basicI18n("webhookBatchMaxEvents"),
      placeholder: basicI18n("webhookBatchMaxEventsPlaceholder"),
      tips: basicI18n("webhookBatchMaxEventsTips"),
      defaultValue: basic.webhook_batch_max_events,
      span: 3,
      section: sec.notify,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "webhook_min_level",
      label: basicI18n("webhookMinLevel"),
      placeholder: "",
      tips: basicI18n("webhookMinLevelTips"),
      defaultValue: basic.webhook_min_level || "",
      span: 3,
      section: sec.notify,
      category: ExFormItemCategory.RADIOS,
      options: newStringOptions(["info", "warn", "error"], true),
    },
    {
      name: "webhook_retries",
      label: basicI18n("webhookRetries"),
      placeholder: basicI18n("webhookRetriesPlaceholder"),
      tips: basicI18n("webhookRetriesTips"),
      defaultValue: basic.webhook_retries,
      span: 3,
      section: sec.notify,
      category: ExFormItemCategory.NUMBER,
    },
    {
      name: "webhook_secret",
      label: basicI18n("webhookSecret"),
      placeholder: basicI18n("webhookSecretPlaceholder"),
      tips: basicI18n("webhookSecretTips"),
      defaultValue: basic.webhook_secret,
      span: 6,
      section: sec.notify,
      category: ExFormItemCategory.TEXT,
    },
    {
      name: "webhook_headers",
      label: basicI18n("webhookHeaders"),
      placeholder: basicI18n("webhookHeadersPlaceholder"),
      tips: basicI18n("webhookHeadersTips"),
      defaultValue: basic.webhook_headers,
      span: 6,
      section: sec.notify,
      category: ExFormItemCategory.TEXTS,
    },
    {
      name: "webhook_template",
      label: basicI18n("webhookTemplate"),
      placeholder: basicI18n("webhookTemplatePlaceholder"),
      tips: basicI18n("webhookTemplateTips"),
      defaultValue: basic.webhook_template,
      span: 6,
      rows: 4,
      section: sec.notify,
      category: ExFormItemCategory.TEXTAREA,
    },
  ];

  if (basicInfo.features.includes("tracing")) {
    items.push({
      name: "sentry",
      label: basicI18n("sentry"),
      placeholder: basicI18n("sentryPlaceholder"),
      defaultValue: basic.sentry,
      span: 6,
      section: sec.notify,
      category: ExFormItemCategory.TEXT,
    });
  }
  if (basicInfo.features.includes("pyroscope")) {
    items.push({
      name: "pyroscope",
      label: basicI18n("pyroscope"),
      placeholder: basicI18n("pyroscopePlaceholder"),
      defaultValue: basic.pyroscope,
      span: 6,
      section: sec.notify,
      category: ExFormItemCategory.TEXT,
    });
  }

  items.push({
    name: "trusted_proxies",
    label: basicI18n("trustedProxies"),
    placeholder: basicI18n("trustedProxiesPlaceholder"),
    tips: basicI18n("trustedProxiesTips"),
    defaultValue: basic.trusted_proxies,
    span: 6,
    section: sec.advanced,
    category: ExFormItemCategory.TEXTS,
  });

  items.push({
    name: "docker_labels_enabled",
    label: basicI18n("dockerLabelsEnabled"),
    placeholder: "",
    tips: basicI18n("dockerLabelsEnabledTips"),
    defaultValue: basic.docker_labels_enabled,
    span: 6,
    section: sec.advanced,
    category: ExFormItemCategory.RADIOS,
    options: newBooleanOptions(false),
  });

  items.push({
    name: "docker_labels_server",
    label: basicI18n("dockerLabelsServer"),
    placeholder: basicI18n("dockerLabelsServerPlaceholder"),
    tips: basicI18n("dockerLabelsServerTips"),
    defaultValue: basic.docker_labels_server,
    span: 3,
    section: sec.advanced,
    category: ExFormItemCategory.TEXT,
  });

  items.push({
    name: "docker_labels_tls_server",
    label: basicI18n("dockerLabelsTlsServer"),
    placeholder: basicI18n("dockerLabelsTlsServerPlaceholder"),
    tips: basicI18n("dockerLabelsTlsServerTips"),
    defaultValue: basic.docker_labels_tls_server,
    span: 3,
    section: sec.advanced,
    category: ExFormItemCategory.TEXT,
  });

  items.push({
    name: "traffic_enabled",
    label: basicI18n("trafficEnabled"),
    placeholder: "",
    tips: basicI18n("trafficEnabledTips"),
    defaultValue: basic.traffic_enabled,
    span: 3,
    section: sec.advanced,
    category: ExFormItemCategory.RADIOS,
    options: newBooleanOptions(true),
  });

  items.push({
    name: "traffic_file",
    label: basicI18n("trafficFile"),
    placeholder: basicI18n("trafficFilePlaceholder"),
    tips: basicI18n("trafficFileTips"),
    defaultValue: basic.traffic_file,
    span: 3,
    section: sec.advanced,
    category: ExFormItemCategory.TEXT,
  });

  items.push({
    name: "auto_backup_interval",
    label: basicI18n("autoBackupInterval"),
    placeholder: basicI18n("autoBackupIntervalPlaceholder"),
    tips: basicI18n("autoBackupIntervalTips"),
    defaultValue: basic.auto_backup_interval,
    span: 3,
    section: sec.advanced,
    category: ExFormItemCategory.TEXT,
    presets: [
      { label: basicI18n("autoBackupIntervalPresetOff"), value: "0s" },
      { label: "12h", value: "12h" },
      { label: "24h", value: "24h" },
      { label: "7d", value: "7d" },
    ],
  });

  items.push({
    name: "auto_backup_max_count",
    label: basicI18n("autoBackupMaxCount"),
    placeholder: basicI18n("autoBackupMaxCountPlaceholder"),
    tips: basicI18n("autoBackupMaxCountTips"),
    defaultValue: basic.auto_backup_max_count,
    span: 3,
    section: sec.advanced,
    category: ExFormItemCategory.NUMBER,
  });

  items.push({
    name: "auto_backup_dir",
    label: basicI18n("autoBackupDir"),
    placeholder: basicI18n("autoBackupDirPlaceholder"),
    tips: basicI18n("autoBackupDirTips"),
    defaultValue: basic.auto_backup_dir,
    span: 3,
    section: sec.advanced,
    category: ExFormItemCategory.TEXT,
  });

  items.push({
    name: "auto_backup_passphrase",
    label: basicI18n("autoBackupPassphrase"),
    placeholder: basicI18n("autoBackupPassphrasePlaceholder"),
    tips: basicI18n("autoBackupPassphraseTips"),
    defaultValue: basic.auto_backup_passphrase,
    span: 3,
    notTrim: true,
    section: sec.advanced,
    category: ExFormItemCategory.PASSWORD,
  });

  items.push({
    name: "error_template",
    label: basicI18n("errorTemplate"),
    placeholder: basicI18n("errorTemplatePlaceholder"),
    tips: basicI18n("errorTemplateTips"),
    defaultValue: basic.error_template,
    span: 6,
    rows: 8,
    section: sec.advanced,
    category: ExFormItemCategory.TEXTAREA,
  });

  // What is shown before "more settings": the first 13 items, which are
  // the Core section and the first two of Logging.
  const defaultShow = 13;

  const schema = z.object({
    name: z.string().optional(),
    threads: newZodNumber().optional(),
    log_level: z.string().optional().or(z.null()),
    log_buffered_size: newZodBytes().optional(),
    grace_period: newZodDuration().optional(),
    graceful_shutdown_timeout: newZodDuration().optional(),
    shutdown_drain_delay: newZodDuration().optional(),
    auto_restart_check_interval: newZodDuration().optional(),
    restart_ready_timeout: newZodDuration().optional(),
    webhook_batch_window: newZodDuration().optional(),
    auto_backup_interval: newZodDuration()
      .optional()
      .or(z.null())
      .refine(
        (val) => {
          if (!val || !val.trim()) {
            return true;
          }
          if (/^\$(?:ENV|FILE):.+/.test(val.trim())) {
            return true;
          }
          const secs = parseDurationSeconds(val);
          return secs !== null && (secs === 0 || secs >= 60);
        },
        {
          error: () => basicI18n("autoBackupIntervalMin"),
        },
      ),
    auto_backup_dir: z.string().optional().or(z.null()),
    auto_backup_max_count: newZodNumber()
      .optional()
      .refine(
        (val) =>
          !val || /^\$(?:ENV|FILE):.+/.test(val) || Number(val) >= 1,
        {
          error: () => basicI18n("autoBackupMaxCountMin"),
        },
      ),
    auto_backup_passphrase: z.string().optional().or(z.null()),
  });

  return (
    <PageShell
      title={basicI18n("title")}
      description={basicI18n("description")}
      width="narrow"
      actions={
        <History
          category="basic"
          name=""
          onRestore={async (data) => update("pingap", "basic", data)}
        />
      }
    >
      <ExForm
        key={version}
        category="basic"
        items={items}
        schema={schema}
        defaultShow={defaultShow}
        sectionActions={{
          [sec.notify]: (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-7 cursor-pointer gap-1.5 text-xs"
              disabled={basicInfo.read_only || testingNotify}
              onClick={() => {
                void handleSendTestNotification();
              }}
            >
              {testingNotify ? (
                <LoaderCircle className="size-3.5 animate-spin" />
              ) : (
                <Send className="size-3.5" />
              )}
              {basicI18n("sendTestNotification")}
            </Button>
          ),
        }}
        onValueChange={(nextPatch) => {
          setPatchState({ version, patch: nextPatch });
        }}
        // The form only carries the fields it shows, and the server replaces
        // the whole [basic] table with what it receives. Start from the loaded
        // config so settings the form has no field for survive a save.
        onSave={async (value) => {
          const data = { ...basic, ...value };
          // All of them ticked is written as `*`: every category, the
          // ones a later version adds included. With one unticked it is
          // the list of the others again.
          // Labels that were all taken out are no labels: an empty list
          // is another configuration than none, and asks for a restart.
          if (data.labels?.length === 0) {
            data.labels = undefined;
          }
          if (!data.auto_backup_interval) {
            delete data.auto_backup_interval;
          }
          if (!data.auto_backup_dir) {
            delete data.auto_backup_dir;
          }
          if (
            data.auto_backup_max_count == null ||
            (data.auto_backup_max_count as unknown) === ""
          ) {
            delete data.auto_backup_max_count;
          }
          if (
            value.auto_backup_passphrase === "******" &&
            typeof basic.auto_backup_passphrase === "string" &&
            basic.auto_backup_passphrase.length > 0
          ) {
            data.auto_backup_passphrase = basic.auto_backup_passphrase;
          } else if (!data.auto_backup_passphrase) {
            delete data.auto_backup_passphrase;
          }
          const chosen = data.webhook_notifications;
          if (
            chosen &&
            (chosen.includes("*") ||
              webhookCategories.every((item) => chosen.includes(item)))
          ) {
            data.webhook_notifications = ["*"];
          }
          return update("pingap", "basic", data);
        }}
      />
    </PageShell>
  );
}
