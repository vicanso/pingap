import { sha256 } from "@/helpers/util";

const PINGAP_LOGIN_TOKEN = "pingap:loginToken";
const PINGAP_TOTP_SESSION = "pingap:totpSession";

export async function saveLoginToken(account: string, password: string) {
  const now = Math.floor(Date.now() / 1000);
  const token = await sha256(`${account}:${password}:${now}`);
  window.localStorage.setItem(PINGAP_LOGIN_TOKEN, `${token}:${now}`);
}

export function getLoginToken() {
  return window.localStorage.getItem(PINGAP_LOGIN_TOKEN) || "";
}

export function removeLoginToken() {
  window.localStorage.removeItem(PINGAP_LOGIN_TOKEN);
  window.localStorage.removeItem(PINGAP_TOTP_SESSION);
}

export function saveTotpSession(token: string) {
  const trimmed = token.trim();
  if (trimmed) {
    window.localStorage.setItem(PINGAP_TOTP_SESSION, trimmed);
  }
}

export function getTotpSession() {
  return window.localStorage.getItem(PINGAP_TOTP_SESSION) || "";
}

export function removeTotpSession() {
  window.localStorage.removeItem(PINGAP_TOTP_SESSION);
}
