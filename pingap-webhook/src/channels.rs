// Copyright 2024-2025 Tree xie.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use base64::{Engine, engine::general_purpose::STANDARD};
use pingap_core::{NotificationLevel, is_ntfy_notification};
use serde_json::{Map, Value};

/// Maximum character count allowed in a Discord webhook `content` field.
pub(crate) const DISCORD_CONTENT_MAX_CHARS: usize = 2000;

/// What a message for ntfy may be long, in bytes. ntfy takes 4096: a
/// longer one is made an attachment where the server keeps those, and is
/// refused where it does not, and the difference of a configuration
/// that was reloaded is easily longer.
pub(crate) const NTFY_MESSAGE_LIMIT: usize = 4000;

/// What the body of a post to ntfy may be long. ntfy reads twice the
/// length of a message and refuses what is longer (`413`); a text of
/// quotes and line feeds is twice as long once it is JSON.
pub(crate) const NTFY_BODY_LIMIT: usize = 8000;

/// A title of ntfy may be 1024 bytes long.
pub(crate) const NTFY_TITLE_LIMIT: usize = 250;

/// What the tags of a message for ntfy may add up to. ntfy takes 512
/// bytes of them and refuses the message that has more.
pub(crate) const NTFY_TAGS_LIMIT: usize = 500;

/// All built-in `webhook_type` names accepted by `pingap-webhook`.
pub const SUPPORTED_WEBHOOK_TYPES: &[&str] = &[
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
];

/// Every notification category emitted across Pingap.
pub const KNOWN_NOTIFICATION_CATEGORIES: &[&str] = &[
    "abnormal_exit",
    "auto_backup_fail",
    "auto_ban",
    "backend_status",
    "diff_config",
    "lets_encrypt",
    "parse_certificate_fail",
    "reload_config",
    "reload_config_fail",
    "restart",
    "restart_fail",
    "service_discover_fail",
    "tls_validity",
    "upstream_status",
];

/// How a post ended.
#[derive(Debug, PartialEq)]
pub(crate) enum Outcome {
    Sent,
    /// Not delivered, and trying again may do it.
    Failed(String),
    /// Not taken by the receiver, for what the post is.
    Refused(String),
}

/// Whose format a webhook posts in.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Kind {
    WeCom,
    DingTalk,
    Feishu,
    Telegram,
    Bark,
    Slack,
    Discord,
    ServerChan,
    /// A topic of ntfy (<https://ntfy.sh>, or a server of one's own).
    Ntfy,
    /// A receiver of the user's own, which gets the fields as JSON.
    Other,
}

impl Kind {
    pub(crate) fn of(webhook_type: &str) -> Self {
        if is_ntfy_notification(webhook_type) {
            return Kind::Ntfy;
        }
        match webhook_type.trim().to_lowercase().as_str() {
            "wecom" => Kind::WeCom,
            "dingtalk" => Kind::DingTalk,
            "feishu" | "lark" => Kind::Feishu,
            "telegram" => Kind::Telegram,
            "bark" => Kind::Bark,
            "slack" => Kind::Slack,
            "discord" => Kind::Discord,
            "serverchan" => Kind::ServerChan,
            _ => Kind::Other,
        }
    }
}

/// Parsed Telegram Bot API destination with query params cleaned from URL.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct TelegramTarget {
    pub(crate) url: String,
    pub(crate) chat_id: String,
    pub(crate) message_thread_id: Option<i64>,
}

/// Extracts `chat_id` (required) and optional `message_thread_id` from a
/// Telegram Bot `/sendMessage` URL and clears query parameters so sensitive
/// query strings are not sent alongside the JSON body.
pub(crate) fn parse_telegram_url(raw: &str) -> Result<TelegramTarget, String> {
    let mut parsed = reqwest::Url::parse(raw.trim())
        .map_err(|_| "telegram webhook url is invalid".to_string())?;
    if !["http", "https"].contains(&parsed.scheme())
        || parsed.host_str().is_none_or(str::is_empty)
    {
        return Err("telegram webhook url must be http or https".to_string());
    }
    let mut chat_id = None;
    let mut message_thread_id = None;
    for (key, value) in parsed.query_pairs() {
        let trimmed = value.trim();
        if key == "chat_id" && !trimmed.is_empty() {
            chat_id = Some(trimmed.to_string());
        } else if key == "message_thread_id" && !trimmed.is_empty() {
            let tid = trimmed.parse::<i64>().map_err(|_| {
                "telegram webhook message_thread_id must be an integer"
                    .to_string()
            })?;
            message_thread_id = Some(tid);
        }
    }
    let chat_id = chat_id.ok_or_else(|| {
        "telegram webhook url is missing chat_id query parameter".to_string()
    })?;
    parsed.set_query(None);
    parsed.set_fragment(None);
    Ok(TelegramTarget {
        url: parsed.to_string(),
        chat_id,
        message_thread_id,
    })
}

/// Computes the Feishu v2 custom bot signature:
/// `base64(HMAC-SHA256(key = "{timestamp}\n{secret}", msg = b""))`.
pub(crate) fn feishu_sign(timestamp_sec: u64, secret: &str) -> String {
    let key = format!("{timestamp_sec}\n{secret}");
    STANDARD.encode(hmac_sha256::HMAC::mac(b"", key.as_bytes()))
}

/// Inserts Feishu `"timestamp"` and `"sign"` fields into a serialized JSON body.
pub(crate) fn apply_feishu_signature(
    body: &str,
    timestamp_sec: u64,
    secret: &str,
) -> String {
    let Ok(mut value) = serde_json::from_str::<Value>(body) else {
        return body.to_string();
    };
    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            "timestamp".to_string(),
            Value::String(timestamp_sec.to_string()),
        );
        obj.insert(
            "sign".to_string(),
            Value::String(feishu_sign(timestamp_sec, secret)),
        );
    }
    value.to_string()
}

/// Truncates `text` to at most `max_chars` Unicode scalar values on a UTF-8
/// boundary, appending `…` when characters were omitted.
pub(crate) fn truncate_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut iter = text.char_indices();
    let Some((cut_idx, _)) = iter.nth(max_chars - 1) else {
        return text.to_string();
    };
    if iter.next().is_none() {
        return text.to_string();
    }
    format!("{}…", &text[..cut_idx])
}

/// `text` cut to `limit` bytes at most, between two characters, with
/// what says that there was more.
pub(crate) fn shortened(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// What a chat robot answered a post with, where that is an error:
/// `{"errcode":300001,"errmsg":"..."}`. An answer that is none of that
/// shape counts as sent, as it did.
pub(crate) fn chat_error(answer: &str) -> Option<String> {
    let value: Value = serde_json::from_str(answer).ok()?;
    let code = value.get("errcode")?.as_i64()?;
    if code == 0 {
        return None;
    }
    let message = value
        .get("errmsg")
        .and_then(|message| message.as_str())
        .unwrap_or_default();
    Some(format!("errcode {code}: {message}"))
}

/// Checks JSON payloads using a `"code"` status field (`0` for Feishu and
/// ServerChan, `200` for Bark). Non-JSON or responses without `"code"` are
/// treated as accepted.
pub(crate) fn json_code_error(answer: &str, ok_code: i64) -> Option<String> {
    let value: Value = serde_json::from_str(answer).ok()?;
    let raw_code = value.get("code")?;
    let code = raw_code
        .as_i64()
        .or_else(|| raw_code.as_str()?.trim().parse::<i64>().ok())?;
    if code == ok_code {
        return None;
    }
    let message = value
        .get("msg")
        .or_else(|| value.get("message"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if message.is_empty() {
        Some(format!("code {code}"))
    } else {
        Some(format!("code {code}: {message}"))
    }
}

/// Inspects Telegram Bot API JSON responses for `"ok": false` and extracts
/// `"description"`.
pub(crate) fn telegram_error(answer: &str) -> Option<String> {
    let value: Value = serde_json::from_str(answer).ok()?;
    if value.get("ok")?.as_bool()? {
        return None;
    }
    if let Some(description) = value
        .get("description")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|desc| !desc.is_empty())
    {
        return Some(description.to_string());
    }
    if let Some(error_code) = value.get("error_code").and_then(Value::as_i64) {
        return Some(format!("error_code {error_code}"));
    }
    Some("telegram request rejected".to_string())
}

/// What ntfy answered a post it did not take with:
/// `{"code":40301,"http":403,"error":"forbidden",...}`.
pub(crate) fn ntfy_error(answer: &str) -> Option<String> {
    let value: Value = serde_json::from_str(answer).ok()?;
    let error = value.get("error")?.as_str()?;
    (!error.is_empty()).then(|| error.to_string())
}

/// Whether `answer` is what ntfy answers a message it has taken with:
/// the message, `{"id":"...","event":"message",...}`.
pub(crate) fn is_ntfy_message(answer: &str) -> bool {
    serde_json::from_str::<Value>(answer)
        .ok()
        .and_then(|value| Some(!value.get("id")?.as_str()?.is_empty()))
        .unwrap_or_default()
}

pub(crate) fn inspect_response(
    kind: Kind,
    status: reqwest::StatusCode,
    answer: &str,
) -> Outcome {
    if status.as_u16() >= 400 {
        return inspect_error_status(kind, status, answer);
    }
    match kind {
        Kind::Other | Kind::Slack | Kind::Discord => Outcome::Sent,
        Kind::Ntfy => {
            if is_ntfy_message(answer) {
                Outcome::Sent
            } else {
                Outcome::Refused(format!(
                    "status {status}, and the answer is not the one of ntfy to a message: the url is redirected, or is not one of an ntfy server"
                ))
            }
        },
        Kind::WeCom | Kind::DingTalk => match chat_error(answer) {
            Some(reason) => Outcome::Refused(reason),
            None => Outcome::Sent,
        },
        Kind::Feishu | Kind::ServerChan => match json_code_error(answer, 0) {
            Some(reason) => Outcome::Refused(reason),
            None => Outcome::Sent,
        },
        Kind::Bark => match json_code_error(answer, 200) {
            Some(reason) => Outcome::Refused(reason),
            None => Outcome::Sent,
        },
        Kind::Telegram => match telegram_error(answer) {
            Some(description) => Outcome::Refused(description),
            None => Outcome::Sent,
        },
    }
}

fn inspect_error_status(
    kind: Kind,
    status: reqwest::StatusCode,
    answer: &str,
) -> Outcome {
    let detail = match kind {
        Kind::Ntfy => ntfy_error(answer),
        Kind::Telegram => telegram_error(answer),
        Kind::Feishu | Kind::ServerChan => json_code_error(answer, 0),
        Kind::Bark => json_code_error(answer, 200),
        Kind::WeCom | Kind::DingTalk => chat_error(answer),
        Kind::Slack | Kind::Discord | Kind::Other => None,
    };
    let reason = match detail.as_deref() {
        Some(msg) => format!("status {status}: {msg}"),
        None => format!("status {status}"),
    };
    if status.is_server_error() || status.as_u16() == 429 {
        return Outcome::Failed(reason);
    }
    if kind == Kind::Telegram
        && let Some(description) = detail
    {
        return Outcome::Refused(description);
    }
    Outcome::Refused(reason)
}

/// Optional target details needed when formatting a specific channel's payload.
pub(crate) struct ChannelTarget<'a> {
    pub(crate) topic: &'a str,
    pub(crate) telegram: Option<&'a TelegramTarget>,
}

/// Builds the Feishu v2 custom bot JSON payload (`msg_type = "text"`).
pub(crate) fn feishu_payload(text: String) -> Map<String, Value> {
    let mut content = Map::new();
    content.insert("text".to_string(), Value::String(text));
    let mut data = Map::new();
    data.insert("msg_type".to_string(), Value::String("text".to_string()));
    data.insert("content".to_string(), Value::Object(content));
    data
}

/// Builds the Telegram Bot `sendMessage` JSON payload.
pub(crate) fn telegram_payload(
    target: Option<&TelegramTarget>,
    text: String,
) -> Map<String, Value> {
    let mut data = Map::new();
    if let Some(target) = target {
        data.insert(
            "chat_id".to_string(),
            Value::String(target.chat_id.clone()),
        );
        if let Some(thread_id) = target.message_thread_id {
            data.insert(
                "message_thread_id".to_string(),
                Value::from(thread_id),
            );
        }
    }
    data.insert("text".to_string(), Value::String(text));
    data
}

/// Builds the Bark push JSON payload.
pub(crate) fn bark_payload(
    title: String,
    body: String,
    level: NotificationLevel,
) -> Map<String, Value> {
    let bark_level = if level == NotificationLevel::Error {
        "timeSensitive"
    } else {
        "active"
    };
    let mut data = Map::new();
    data.insert("title".to_string(), Value::String(title));
    data.insert("body".to_string(), Value::String(body));
    data.insert("group".to_string(), Value::String("pingap".to_string()));
    data.insert("level".to_string(), Value::String(bark_level.to_string()));
    data
}

/// Builds the Slack Incoming Webhook JSON payload.
pub(crate) fn slack_payload(text: String) -> Map<String, Value> {
    let mut data = Map::new();
    data.insert("text".to_string(), Value::String(text));
    data
}

/// Builds the Discord Webhook JSON payload, UTF-8 truncated to 2000 characters.
pub(crate) fn discord_payload(content: &str) -> Map<String, Value> {
    let mut data = Map::new();
    data.insert(
        "content".to_string(),
        Value::String(truncate_chars(content, DISCORD_CONTENT_MAX_CHARS)),
    );
    data
}

/// Builds the ServerChan JSON payload.
pub(crate) fn serverchan_payload(
    title: String,
    desp: String,
) -> Map<String, Value> {
    let mut data = Map::new();
    data.insert("title".to_string(), Value::String(title));
    data.insert("desp".to_string(), Value::String(desp));
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use reqwest::StatusCode;

    #[test]
    fn test_truncate_chars_and_shortened_utf8_boundaries() {
        assert_eq!("", truncate_chars("", 0));
        assert_eq!("", truncate_chars("hello", 0));
        assert_eq!("", truncate_chars("🎉中文", 0));

        assert_eq!("…", truncate_chars("🎉中文", 1));
        assert_eq!("🎉…", truncate_chars("🎉中文", 2));
        assert_eq!("中…", truncate_chars("中文🎉", 2));
        assert_eq!("中文🎉", truncate_chars("中文🎉", 3));
        assert_eq!("a中…", truncate_chars("a中🎉b", 3));

        assert_eq!("", shortened("", 0));
        assert_eq!("…", shortened("abc", 0));
        // "a中b": 'a' (1B), '中' (3B at 1..4), 'b' (1B)
        assert_eq!("a…", shortened("a中b", 2));
        assert_eq!("a…", shortened("a中b", 3));
        assert_eq!("a中…", shortened("a中b", 4));
        // "🎉a": '🎉' (4B at 0..4), 'a' (1B)
        assert_eq!("…", shortened("🎉a", 3));
        assert_eq!("🎉…", shortened("🎉a", 4));
        // Exact byte budget returns input untouched.
        assert_eq!("中🎉", shortened("中🎉", 7));
    }

    #[test]
    fn test_parse_telegram_url_validation_and_fragment_stripping() {
        // spellchecker:off
        assert_eq!(
            Err("telegram webhook url is invalid".to_string()),
            parse_telegram_url("not a url")
        );
        assert_eq!(
            Err("telegram webhook url must be http or https".to_string()),
            parse_telegram_url(
                "ftp://api.telegram.org/botTOKEN/sendMessage?chat_id=1",
            )
        );
        assert_eq!(
            Err("telegram webhook url must be http or https".to_string()),
            parse_telegram_url("file:///botTOKEN/sendMessage?chat_id=1")
        );
        assert_eq!(
            Err("telegram webhook url is invalid".to_string()),
            parse_telegram_url("https://?chat_id=1")
        );
        assert_eq!(
            Err("telegram webhook url is invalid".to_string()),
            parse_telegram_url("http://:8080/botTOKEN/sendMessage?chat_id=1")
        );
        assert_eq!(
            Err("telegram webhook message_thread_id must be an integer"
                .to_string()),
            parse_telegram_url(
                "https://api.telegram.org/botTOKEN/sendMessage?chat_id=1&message_thread_id=abc",
            )
        );
        assert_eq!(
            Err("telegram webhook url is missing chat_id query parameter"
                .to_string()),
            parse_telegram_url(
                "https://api.telegram.org/botTOKEN/sendMessage?message_thread_id=1",
            )
        );

        let with_fragment = parse_telegram_url(
            "https://api.telegram.org/botTOKEN/sendMessage?chat_id=-10042&message_thread_id=9&extra=secret#frag",
        )
        .unwrap();
        assert_eq!(
            TelegramTarget {
                url: "https://api.telegram.org/botTOKEN/sendMessage"
                    .to_string(),
                chat_id: "-10042".to_string(),
                message_thread_id: Some(9),
            },
            with_fragment
        );

        let http_no_thread = parse_telegram_url(
            "http://127.0.0.1:8081/botTOKEN/sendMessage?chat_id=99&message_thread_id=#top",
        )
        .unwrap();
        assert_eq!(
            TelegramTarget {
                url: "http://127.0.0.1:8081/botTOKEN/sendMessage".to_string(),
                chat_id: "99".to_string(),
                message_thread_id: None,
            },
            http_no_thread
        );
        // spellchecker:on
    }

    #[test]
    fn test_json_code_error_string_code_and_telegram_error_fallbacks() {
        assert_eq!(
            Some("code 500: internal error".to_string()),
            json_code_error(r#"{"code":"500","message":"internal error"}"#, 0)
        );
        assert_eq!(
            Some("code 500: bad".to_string()),
            json_code_error(r#"{"code":" 500 ","msg":" bad "}"#, 200)
        );
        assert_eq!(
            Some("code 500".to_string()),
            json_code_error(r#"{"code":"500"}"#, 0)
        );
        assert_eq!(None, json_code_error(r#"{"code":"200"}"#, 200));
        assert_eq!(None, json_code_error(r#"{"code":"not_a_num"}"#, 0));
        assert_eq!(None, json_code_error("not json", 0));

        assert_eq!(
            Some("error_code 429".to_string()),
            telegram_error(r#"{"ok":false,"error_code":429}"#)
        );
        assert_eq!(
            Some("error_code 401".to_string()),
            telegram_error(
                r#"{"ok":false,"error_code":401,"description":"   "}"#,
            )
        );
        assert_eq!(
            Some("telegram request rejected".to_string()),
            telegram_error(r#"{"ok":false}"#)
        );
        assert_eq!(
            Some("Bad Request".to_string()),
            telegram_error(r#"{"ok":false,"description":"  Bad Request  "}"#)
        );
        assert_eq!(None, telegram_error(r#"{"ok":true}"#));
        assert_eq!(None, telegram_error("oops"));
    }

    #[test]
    fn test_inspect_response_429_vs_4xx_and_success_shapes() {
        assert_eq!(
            Outcome::Failed("status 429 Too Many Requests".to_string()),
            inspect_response(Kind::Other, StatusCode::TOO_MANY_REQUESTS, "")
        );
        assert_eq!(
            Outcome::Failed(
                "status 429 Too Many Requests: rate limited".to_string()
            ),
            inspect_response(
                Kind::Ntfy,
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"error":"rate limited"}"#,
            )
        );
        assert_eq!(
            Outcome::Failed(
                "status 429 Too Many Requests: error_code 429".to_string()
            ),
            inspect_response(
                Kind::Telegram,
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"ok":false,"error_code":429}"#,
            )
        );
        assert_eq!(
            Outcome::Failed(
                "status 503 Service Unavailable: code 500: upstream down"
                    .to_string()
            ),
            inspect_response(
                Kind::Feishu,
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"code":"500","message":"upstream down"}"#,
            )
        );

        assert_eq!(
            Outcome::Refused("status 400 Bad Request".to_string()),
            inspect_response(Kind::Other, StatusCode::BAD_REQUEST, "bad")
        );
        assert_eq!(
            Outcome::Refused(
                "status 403 Forbidden: code 500: forbidden".to_string()
            ),
            inspect_response(
                Kind::Feishu,
                StatusCode::FORBIDDEN,
                r#"{"code":"500","msg":"forbidden"}"#,
            )
        );
        assert_eq!(
            Outcome::Refused("chat not found".to_string()),
            inspect_response(
                Kind::Telegram,
                StatusCode::BAD_REQUEST,
                r#"{"ok":false,"description":"chat not found"}"#,
            )
        );
        assert_eq!(
            Outcome::Refused("status 404 Not Found".to_string()),
            inspect_response(Kind::Telegram, StatusCode::NOT_FOUND, "html")
        );
        assert_eq!(
            Outcome::Sent,
            inspect_response(Kind::Slack, StatusCode::OK, "ok")
        );
    }
}
