// Copyright 2024-2026 Tree xie.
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

use super::channels::{
    ChannelTarget, Kind, NTFY_BODY_LIMIT, NTFY_MESSAGE_LIMIT, NTFY_TAGS_LIMIT,
    NTFY_TITLE_LIMIT, bark_payload, discord_payload, feishu_payload,
    serverchan_payload, shortened, slack_payload, telegram_payload,
};
use pingap_core::NotificationLevel;
use serde_json::{Map, Value};

/// What is posted, as the parts a template is made of.
pub(crate) struct Message {
    pub(crate) name: String,
    /// The labels of the deployment, each a key and a value.
    pub(crate) labels: Vec<(String, String)>,
    pub(crate) version: String,
    pub(crate) level: NotificationLevel,
    pub(crate) title: String,
    pub(crate) hostname: String,
    pub(crate) ip: String,
    pub(crate) category: String,
    pub(crate) message: String,
    pub(crate) count: usize,
}

impl Message {
    /// The labels in one line: `cluster=sh-prod, env=prod`.
    fn labels_text(&self) -> String {
        self.labels
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// What stands for `{{name}}` in a template.
    fn part(&self, name: &str) -> Option<String> {
        // One label, `{{label.cluster}}`: nothing where the deployment
        // has no such label, so that one template does for all of them.
        if let Some(key) = name.strip_prefix("label.") {
            return Some(
                self.labels
                    .iter()
                    .find(|(name, _)| name == key)
                    .map(|(_, value)| value.clone())
                    .unwrap_or_default(),
            );
        }
        Some(match name {
            "name" => self.name.clone(),
            "version" => self.version.clone(),
            "labels" => self.labels_text(),
            "level" => self.level.to_string(),
            "title" => self.title.clone(),
            "hostname" => self.hostname.clone(),
            "ip" => self.ip.clone(),
            "category" => self.category.clone(),
            "count" => self.count.to_string(),
            "message" => self.message.clone(),
            _ => return None,
        })
    }

    /// `template` with each `{{part}}` replaced, as `escape` has it.
    ///
    /// In one pass over the template: what is put in is not looked
    /// through again. Replaced one part after the other, a title that
    /// read `{{message}}` had the message put where the title belonged.
    pub(crate) fn render(
        &self,
        template: &str,
        escape: fn(&str) -> String,
    ) -> String {
        let mut text =
            String::with_capacity(template.len() + self.message.len());
        let mut rest = template;
        while let Some(start) = rest.find("{{") {
            text.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let part = after
                .find("}}")
                .and_then(|end| Some((end, self.part(&after[..end])?)));
            match part {
                Some((end, value)) => {
                    text.push_str(&escape(&value));
                    rest = &after[end + 2..];
                },
                // Not one of the parts: it stands as it is written.
                None => {
                    text.push_str("{{");
                    rest = after;
                },
            }
        }
        text.push_str(rest);
        text
    }

    fn display_title(&self) -> String {
        let title = if self.title.is_empty() {
            &self.category
        } else {
            &self.title
        };
        // Ahead of it, the deployment it is about, where that has a name
        // of its own: the title is all a phone shows of a message.
        if self.name == pingap_core::DEFAULT_IDENTITY_NAME {
            title.clone()
        } else {
            format!("{}: {title}", self.name)
        }
    }

    fn plain_text(&self, template: Option<&str>) -> String {
        if let Some(template) = template {
            return self.render(template, |text| text.to_string());
        }
        let heading = if self.title.is_empty() {
            format!("[{}] {} ({})", self.level, self.name, self.category)
        } else {
            format!(
                "[{}] {}: {} ({})",
                self.level, self.name, self.title, self.category
            )
        };
        let mut lines = vec![heading, format!("hostname: {}", self.hostname)];
        if !self.ip.is_empty() {
            lines.push(format!("ip: {}", self.ip));
        }
        let labels = self.labels_text();
        if !labels.is_empty() {
            lines.push(format!("labels: {labels}"));
        }
        lines.push(format!("version: {}", self.version));
        if !self.message.is_empty() {
            lines.push(String::new());
            lines.push(self.message.clone());
        }
        lines.join("\n")
    }

    fn push_body(&self, template: Option<&str>, markdown: bool) -> String {
        if let Some(template) = template {
            return self.render(template, |text| text.to_string());
        }
        let mut meta = vec![
            format!("level: {}", self.level),
            format!("category: {}", self.category),
            format!("hostname: {}", self.hostname),
        ];
        if !self.ip.is_empty() {
            meta.push(format!("ip: {}", self.ip));
        }
        let labels = self.labels_text();
        if !labels.is_empty() {
            meta.push(format!("labels: {labels}"));
        }
        meta.push(format!("version: {}", self.version));
        let meta_text = if markdown {
            meta.into_iter()
                .map(|line| format!("- {line}"))
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            meta.join("\n")
        };
        if self.message.is_empty() {
            meta_text
        } else {
            format!("{}\n\n{meta_text}", self.message)
        }
    }

    /// The message as ntfy is given it, for `topic`.
    ///
    /// The level is the priority (default, high, the highest) and the
    /// first tag, which ntfy shows as a sign in front of the title. The
    /// categories are tags as well: a subscription can be told to show
    /// some of them. The title is the one of the notification, or the
    /// category where it has none, which is most of them.
    fn ntfy(&self, template: Option<&str>, topic: &str) -> Map<String, Value> {
        let (priority, sign) = match self.level {
            NotificationLevel::Error => (5, "rotating_light"),
            NotificationLevel::Warn => (4, "warning"),
            NotificationLevel::Info => (3, "information_source"),
        };
        // The labels are tags as well, `cluster=sh-prod`. ntfy takes the
        // tags as one list with commas between them, and no more than
        // 512 bytes of them in all: a message with more is refused, so
        // the labels that find no room among them are told in the text.
        let mut tags: Vec<String> = std::iter::once(sign)
            .chain(self.category.split(',').filter(|tag| !tag.is_empty()))
            .map(str::to_string)
            .collect();
        let mut used: usize = tags.iter().map(String::len).sum();
        let mut left_out = vec![];
        for (key, value) in self.labels.iter() {
            let tag = format!("{key}={}", value.replace(',', " "));
            if used + tag.len() <= NTFY_TAGS_LIMIT {
                used += tag.len();
                tags.push(tag);
            } else {
                left_out.push(tag);
            }
        }
        let rendered = template
            .map(|template| self.render(template, |text| text.to_string()));
        // The text, of `limit` bytes at most.
        let text = |limit: usize| match &rendered {
            Some(rendered) => shortened(rendered, limit),
            None => {
                // Who it is from goes last, and is kept when the
                // message is cut.
                let mut from = self.hostname.clone();
                if !self.ip.is_empty() {
                    from = format!("{from} ({})", self.ip);
                }
                from = format!("{from}, v{}", self.version);
                if !left_out.is_empty() {
                    from = format!("{from}\n{}", left_out.join(", "));
                }
                let room = limit.saturating_sub(from.len() + 2);
                format!("{}\n\n{from}", shortened(&self.message, room))
            },
        };
        let title = self.display_title();
        let tags = tags.into_iter().map(Value::String).collect();
        let mut data = Map::new();
        data.insert("topic".to_string(), Value::String(topic.to_string()));
        data.insert(
            "title".to_string(),
            Value::String(shortened(&title, NTFY_TITLE_LIMIT)),
        );
        data.insert("priority".to_string(), Value::from(priority));
        data.insert("tags".to_string(), Value::Array(tags));
        // As much of the text as the body has room for: what the JSON
        // is longer by than ntfy reads is taken off the text, which
        // makes the JSON shorter by as much at least.
        let mut limit = NTFY_MESSAGE_LIMIT;
        loop {
            data.insert("message".to_string(), Value::String(text(limit)));
            let over = Value::Object(data.clone())
                .to_string()
                .len()
                .saturating_sub(NTFY_BODY_LIMIT);
            if over == 0 || limit == 0 {
                return data;
            }
            limit = limit.saturating_sub(over);
        }
    }

    /// The body of the post for a webhook of `kind`. `topic` is the one
    /// of ntfy, and nothing to the others.
    #[cfg(test)]
    pub(crate) fn body(
        &self,
        kind: Kind,
        template: Option<&str>,
        topic: &str,
    ) -> String {
        self.body_with_target(
            kind,
            template,
            &ChannelTarget {
                topic,
                telegram: None,
            },
        )
    }

    pub(crate) fn body_with_target(
        &self,
        kind: Kind,
        template: Option<&str>,
        target: &ChannelTarget<'_>,
    ) -> String {
        // The markdown of a chat message: the template as it is filled
        // in, or the one that is built in.
        let markdown = || match template {
            Some(template) => self.render(template, |text| text.to_string()),
            None => {
                let color_type = match self.level {
                    NotificationLevel::Error => "warning",
                    NotificationLevel::Warn => "warning",
                    _ => "comment",
                };
                // The labels have a line where there are some.
                let mut labels = self.labels_text();
                if !labels.is_empty() {
                    labels = format!("\n                >labels: {labels}");
                }
                format!(
                    r###" <font color="{color_type}">{}({})</font>
                >title: {}
                >hostname: {}
                >ip: {}{labels}
                >version: {}
                >category: {}
                >message: {}"###,
                    self.name,
                    self.level,
                    self.title,
                    self.hostname,
                    self.ip,
                    self.version,
                    self.category,
                    self.message
                )
            },
        };
        let mut data = Map::new();
        match kind {
            Kind::WeCom => {
                let mut markdown_data = Map::new();
                markdown_data
                    .insert("content".to_string(), Value::String(markdown()));
                data.insert(
                    "msgtype".to_string(),
                    Value::String("markdown".to_string()),
                );
                data.insert(
                    "markdown".to_string(),
                    Value::Object(markdown_data),
                );
            },
            Kind::DingTalk => {
                let mut markdown_data = Map::new();
                markdown_data.insert(
                    "title".to_string(),
                    Value::String(self.category.clone()),
                );
                markdown_data
                    .insert("text".to_string(), Value::String(markdown()));
                data.insert(
                    "msgtype".to_string(),
                    Value::String("markdown".to_string()),
                );
                data.insert(
                    "markdown".to_string(),
                    Value::Object(markdown_data),
                );
            },
            Kind::Feishu => data = feishu_payload(self.plain_text(template)),
            Kind::Telegram => {
                data = telegram_payload(
                    target.telegram,
                    self.plain_text(template),
                );
            },
            Kind::Bark => {
                data = bark_payload(
                    self.display_title(),
                    self.push_body(template, false),
                    self.level,
                );
            },
            Kind::Slack => data = slack_payload(self.plain_text(template)),
            Kind::Discord => {
                data = discord_payload(&self.plain_text(template));
            },
            Kind::ServerChan => {
                data = serverchan_payload(
                    self.display_title(),
                    self.push_body(template, true),
                );
            },
            Kind::Ntfy => data = self.ntfy(template, target.topic),
            Kind::Other => {
                // The body is the template's to say, whole: what goes
                // into it is escaped for the JSON string it stands in.
                if let Some(template) = template {
                    return self.render(template, |text| {
                        let quoted =
                            Value::String(text.to_string()).to_string();
                        quoted[1..quoted.len() - 1].to_string()
                    });
                }
                data.insert(
                    "name".to_string(),
                    Value::String(self.name.clone()),
                );
                // The two chat formats have it in their text; this one
                // left it out, though every notification has one.
                data.insert(
                    "title".to_string(),
                    Value::String(self.title.clone()),
                );
                data.insert(
                    "level".to_string(),
                    Value::String(self.level.to_string()),
                );
                data.insert(
                    "hostname".to_string(),
                    Value::String(self.hostname.clone()),
                );
                data.insert("ip".to_string(), Value::String(self.ip.clone()));
                data.insert(
                    "version".to_string(),
                    Value::String(self.version.clone()),
                );
                // An object, empty where the deployment has no labels.
                data.insert(
                    "labels".to_string(),
                    Value::Object(
                        self.labels
                            .iter()
                            .map(|(key, value)| {
                                (key.clone(), Value::String(value.clone()))
                            })
                            .collect(),
                    ),
                );
                data.insert(
                    "category".to_string(),
                    Value::String(self.category.clone()),
                );
                data.insert(
                    "message".to_string(),
                    Value::String(self.message.clone()),
                );
            },
        }
        Value::Object(data).to_string()
    }
}

/// Returns a list of non-loopback IP addresses (both IPv4 and IPv6) for the local machine
///
/// # Returns
/// A vector of IP addresses as strings
pub(crate) fn local_ip_list() -> Vec<String> {
    let mut ip_list = vec![];

    if let Ok(value) = local_ip_address::local_ip() {
        ip_list.push(value);
    }
    if let Ok(value) = local_ip_address::local_ipv6() {
        ip_list.push(value);
    }

    ip_list
        .iter()
        .filter(|item| !item.is_loopback())
        .map(|item| item.to_string())
        .collect()
}
