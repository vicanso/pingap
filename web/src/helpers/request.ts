import axios, { AxiosRequestConfig, AxiosResponse } from "axios";
import HTTPError from "./http-error";

import {
  getLoginToken,
  getTotpSession,
  removeLoginToken,
  saveTotpSession,
} from "@/states/token";

const requestedAt = "X-Requested-At";
const request = axios.create({
  // 默认超时为10秒
  timeout: 10 * 1000,
});

function readHeaderValue(
  headers: AxiosResponse["headers"] | undefined,
  name: string,
): string {
  if (!headers) {
    return "";
  }
  const lower = name.toLowerCase();
  if (typeof (headers as { get?: (k: string) => unknown }).get === "function") {
    const val = (headers as { get: (k: string) => unknown }).get(lower);
    if (typeof val === "string") {
      return val;
    }
  }
  const record = headers as Record<string, unknown>;
  const direct = record[lower] ?? record[name];
  return typeof direct === "string" ? direct : "";
}

request.interceptors.request.use(
  (config) => {
    const token = getLoginToken();
    if (token) {
      config.headers["Authorization"] = token;
    }
    const totpSession = getTotpSession();
    if (totpSession) {
      config.headers["X-Pingap-Totp-Session"] = totpSession;
    }
    // 对请求的query部分清空值
    if (config.params) {
      Object.keys(config.params).forEach((element) => {
        // 空字符
        if (config.params[element] === "") {
          delete config.params[element];
        }
      });
    }
    config.url = `./api${config.url}`;
    if (config.headers) {
      config.headers[requestedAt] = `${Date.now()}`;
    }
    return config;
  },
  (err) => {
    return Promise.reject(err);
  },
);

// addRequestStats 添加http请求的相关记录
function addRequestStats(
  config: AxiosRequestConfig | undefined,
  res: AxiosResponse | undefined,
  he: HTTPError | undefined,
): void {
  const data: Record<string, unknown> = {};
  if (config) {
    data.method = config.method;
    data.url = config.url;
    data.data = config.data;
    if (config.headers) {
      const value = config.headers[requestedAt];
      data.use = Date.now() - Number(value);
    }
  }
  if (res) {
    data.status = res.status;
  }
  if (he) {
    data.message = he.message;
  }
  // httpRequests.add(data);
}

// 设置接口最少要x ms才完成，能让客户看到loading
const minUse = 300;
const timeoutErrorCodes = ["ECONNABORTED", "ECONNREFUSED", "ECONNRESET"];
request.interceptors.response.use(
  async (res) => {
    addRequestStats(res.config, res, undefined);
    const totpSession = readHeaderValue(res.headers, "x-pingap-totp-session");
    if (totpSession) {
      saveTotpSession(totpSession);
    }
    // 根据请求开始时间计算耗时，并判断是否需要延时响应
    if (res.config.method != "get" && res.config.headers) {
      const value = res.config.headers[requestedAt];
      if (value) {
        const use = Date.now() - Number(value);
        if (use >= 0 && use < minUse) {
          await new Promise((resolve) => setTimeout(resolve, minUse - use));
        }
      }
    }
    return res;
  },
  (err) => {
    const { response } = err;

    const he = new HTTPError("Unknown error");
    // Axios network failures have no response — guard before reading status.
    he.status = response?.status ?? 0;
    if (response) {
      const totpReq = readHeaderValue(
        response.headers,
        "x-pingap-totp-required",
      );
      if (totpReq.trim().toLowerCase() === "true") {
        he.totpRequired = true;
      }
    }
    if (he.status == 401) {
      removeLoginToken();
      // Hash router: avoid a hard reload, and don't bounce if already on login.
      const hash = window.location.hash || "";
      if (!hash.includes("/login")) {
        window.location.hash = "#/login";
      }
    }
    if (timeoutErrorCodes.includes(err.code)) {
      he.category = "timeout";
      he.message = "Request timeout";
    } else if (response) {
      he.data = response.data;
      if (response.data && typeof response.data === "object") {
        const body = response.data as Record<string, unknown>;
        if (typeof body.code === "string") {
          he.code = body.code;
        }
      }
      if (response.data && response.data.message) {
        he.message = response.data.message;
        he.category = response.data.category;
      } else {
        he.exception = true;
        he.category = "exception";
        he.message = response.data || "Unknown error";
      }
    }
    addRequestStats(response?.config, response, he);
    return Promise.reject(he);
  },
);

export default request;
