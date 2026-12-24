export interface ExFormOption {
  label: string;
  option: string;
  value: string | number | boolean | null;
  badge?: string;
}
import { pascal } from "radash";
import i18n from "@/i18n";

export function getPluginSteps(category: string) {
  const defaultPluginSteps = newStringOptions(
    ["request", "proxy_upstream", "response"],
    true,
  );
  const allPluginSteps = newStringOptions(
    ["request", "proxy_upstream", "response", "early_request"],
    true,
  );

  const pluginSupportSteps: Record<string, number[]> = {};
  pluginSupportSteps[PluginCategory.STATS] = [0, 1];
  pluginSupportSteps[PluginCategory.LIMIT] = [0, 1];
  pluginSupportSteps[PluginCategory.COMPRESSION] = [0];
  pluginSupportSteps[PluginCategory.ACCEPT_ENCODING] = [0];
  pluginSupportSteps[PluginCategory.ADMIN] = [0];
  pluginSupportSteps[PluginCategory.DIRECTORY] = [0, 1];
  pluginSupportSteps[PluginCategory.MOCK] = [0];
  pluginSupportSteps[PluginCategory.REQUEST_ID] = [0, 1];
  pluginSupportSteps[PluginCategory.IP_RESTRICTION] = [0];
  pluginSupportSteps[PluginCategory.UA_RESTRICTION] = [0];
  pluginSupportSteps[PluginCategory.JA4_RESTRICTION] = [0];
  pluginSupportSteps[PluginCategory.REFERER_RESTRICTION] = [0];
  pluginSupportSteps[PluginCategory.KEY_AUTH] = [0];
  pluginSupportSteps[PluginCategory.BASIC_AUTH] = [0];
  pluginSupportSteps[PluginCategory.COMBINED_AUTH] = [0];
  pluginSupportSteps[PluginCategory.JWT] = [0];
  pluginSupportSteps[PluginCategory.CACHE] = [0];
  pluginSupportSteps[PluginCategory.REDIRECT] = [0];
  pluginSupportSteps[PluginCategory.PING] = [0];
  pluginSupportSteps[PluginCategory.RESPONSE_HEADERS] = [2];
  pluginSupportSteps[PluginCategory.SUB_FILTER] = [2];
  pluginSupportSteps[PluginCategory.CSRF] = [0];
  pluginSupportSteps[PluginCategory.CORS] = [0];
  pluginSupportSteps[PluginCategory.IMAGE_OPTIM] = [2];
  pluginSupportSteps[PluginCategory.TRAFFIC_SPLITTING] = [0];
  pluginSupportSteps[PluginCategory.GEO_RESTRICTION] = [0];
  pluginSupportSteps[PluginCategory.FORWARD_AUTH] = [0];
  pluginSupportSteps[PluginCategory.REQUEST_HEADERS] = [0, 1];
  pluginSupportSteps[PluginCategory.URI_BLOCK] = [0];
  pluginSupportSteps[PluginCategory.MAINTENANCE] = [0];
  pluginSupportSteps[PluginCategory.BANDWIDTH_LIMIT] = [0];
  pluginSupportSteps[PluginCategory.ERROR_PAGE] = [0];
  pluginSupportSteps[PluginCategory.HMAC_AUTH] = [0];
  pluginSupportSteps[PluginCategory.MIRROR] = [0, 1];
  pluginSupportSteps[PluginCategory.OIDC] = [0];
  pluginSupportSteps[PluginCategory.HEALTH] = [0];
  pluginSupportSteps[PluginCategory.TOKEN_QUOTA] = [0, 1];
  pluginSupportSteps[PluginCategory.CREDENTIAL_POOL] = [0, 1];
  pluginSupportSteps[PluginCategory.LLM_ROUTER] = [0, 1];
  pluginSupportSteps[PluginCategory.AUTO_BAN] = [0, 3];
  pluginSupportSteps[PluginCategory.STATUS_PAGE] = [0];

  const steps = pluginSupportSteps[category];
  if (steps) {
    const arr: ExFormOption[] = [];
    for (let index = 0; index < allPluginSteps.length; index++) {
      if (steps.indexOf(index) !== -1) {
        arr.push(allPluginSteps[index]);
      }
    }
    return arr;
  }
  return defaultPluginSteps;
}

export function getPrimaryPluginStepLabel(category: string): string {
  const steps = getPluginSteps(category);
  return steps[0]?.option || "request";
}

export function newBooleanOptions(defaultHint?: boolean) {
  const unsetLabel =
    defaultHint === true
      ? `${i18n.t("optionUnset")} (${i18n.t("optionDefaultYes")})`
      : defaultHint === false
        ? `${i18n.t("optionUnset")} (${i18n.t("optionDefaultNo")})`
        : i18n.t("optionUnset");
  const options: ExFormOption[] = [
    {
      label: i18n.t("optionYes"),
      option: "yes",
      value: true,
    },
    {
      label: i18n.t("optionNo"),
      option: "no",
      value: false,
    },
    {
      // Optional / unset — distinct from an explicit No.
      label: unsetLabel,
      option: "none",
      value: null,
    },
  ];
  return options;
}

export function newStringOptions(
  values: string[],
  pascalFormat: boolean,
  withNone = false,
) {
  const options: ExFormOption[] = values.map((value) => {
    let label = value;
    if (pascalFormat) {
      label = pascal(value);
    }
    return {
      label,
      option: value,
      value: value,
    };
  });
  if (withNone) {
    options.unshift({
      label: i18n.t("optionUnset"),
      option: "none",
      value: "",
    });
  }
  return options;
}

export enum ExFormItemCategory {
  TEXT = "text",
  PASSWORD = "password",
  CHECKBOX = "checkbox",
  LABEL = "label",
  TEXTAREA = "textarea",
  SELECT = "select",
  INPUT_SELECT = "inputSelect",
  MULTI_SELECT = "multiSelect",
  RADIOS = "radios",
  NUMBER = "number",
  DATETIME = "datetime",
  EDITOR = "editor",
  TEXTS = "texts",
  JSON = "json",
  KV_LIST = "kvList",
  SORT_CHECKBOXS = "sortCheckboxs",
  COMBINED_AUTHS = "combinedAuths",
  PLUGIN_CATEGORY = "pluginCategory",
}

export enum PluginCategory {
  STATS = "stats",
  LIMIT = "limit",
  COMPRESSION = "compression",
  ACCEPT_ENCODING = "accept_encoding",
  ADMIN = "admin",
  DIRECTORY = "directory",
  MOCK = "mock",
  REQUEST_ID = "request_id",
  IP_RESTRICTION = "ip_restriction",
  UA_RESTRICTION = "ua_restriction",
  JA4_RESTRICTION = "ja4_restriction",
  KEY_AUTH = "key_auth",
  BASIC_AUTH = "basic_auth",
  COMBINED_AUTH = "combined_auth",
  JWT = "jwt",
  CACHE = "cache",
  REDIRECT = "redirect",
  PING = "ping",
  RESPONSE_HEADERS = "response_headers",
  SUB_FILTER = "sub_filter",
  REFERER_RESTRICTION = "referer_restriction",
  IMAGE_OPTIM = "image_optim",
  CSRF = "csrf",
  CORS = "cors",
  TRAFFIC_SPLITTING = "traffic_splitting",
  GEO_RESTRICTION = "geo_restriction",
  FORWARD_AUTH = "forward_auth",
  REQUEST_HEADERS = "request_headers",
  URI_BLOCK = "uri_block",
  MAINTENANCE = "maintenance",
  BANDWIDTH_LIMIT = "bandwidth_limit",
  ERROR_PAGE = "error_page",
  HMAC_AUTH = "hmac_auth",
  MIRROR = "mirror",
  OIDC = "oidc",
  HEALTH = "health",
  TOKEN_QUOTA = "token_quota",
  CREDENTIAL_POOL = "credential_pool",
  LLM_ROUTER = "llm_router",
  AUTO_BAN = "auto_ban",
  STATUS_PAGE = "status_page",
}
