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

//! Tokenizer and recursive-descent AST parser for Nginx configuration files.

use super::read_quoted_word;
use crate::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NginxItem {
    Directive(Vec<String>),
    Block(Vec<String>, Vec<NginxItem>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NginxTok {
    Word(String),
    LBrace,
    RBrace,
    Semi,
}

fn read_nginx_bare_word(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) -> String {
    let mut word = String::new();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() || matches!(c, '{' | '}' | ';' | '#') {
            break;
        }
        word.push(c);
        chars.next();
    }
    word
}

fn tokenize_nginx(input: &str) -> Result<Vec<NginxTok>> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        if ch == '#' {
            for c in chars.by_ref() {
                if c == '\n' {
                    break;
                }
            }
            continue;
        }
        match ch {
            '{' => {
                chars.next();
                tokens.push(NginxTok::LBrace);
            },
            '}' => {
                chars.next();
                tokens.push(NginxTok::RBrace);
            },
            ';' => {
                chars.next();
                tokens.push(NginxTok::Semi);
            },
            '\'' | '"' => {
                let quote = chars.next().unwrap_or(ch);
                let (word, closed) = read_quoted_word(&mut chars, quote, true);
                if !closed {
                    return Err(Error::Invalid {
                        message: "unterminated quoted string in nginx config"
                            .to_string(),
                    });
                }
                tokens.push(NginxTok::Word(word));
            },
            _ => tokens.push(NginxTok::Word(read_nginx_bare_word(&mut chars))),
        }
    }
    Ok(tokens)
}

fn parse_nginx_items(
    tokens: &[NginxTok],
    pos: &mut usize,
    stop_at_rbrace: bool,
) -> Result<Vec<NginxItem>> {
    let mut items = Vec::new();
    let mut current: Vec<String> = Vec::new();
    while *pos < tokens.len() {
        match &tokens[*pos] {
            NginxTok::Word(word) => {
                current.push(word.clone());
                *pos += 1;
            },
            NginxTok::Semi => {
                *pos += 1;
                if !current.is_empty() {
                    items.push(NginxItem::Directive(std::mem::take(
                        &mut current,
                    )));
                }
            },
            NginxTok::LBrace => {
                *pos += 1;
                let head = std::mem::take(&mut current);
                let body = parse_nginx_items(tokens, pos, true)?;
                items.push(NginxItem::Block(head, body));
            },
            NginxTok::RBrace => {
                if !stop_at_rbrace {
                    return Err(Error::Invalid {
                        message: "unexpected '}' in nginx config".to_string(),
                    });
                }
                if !current.is_empty() {
                    items.push(NginxItem::Directive(std::mem::take(
                        &mut current,
                    )));
                }
                *pos += 1;
                return Ok(items);
            },
        }
    }
    if stop_at_rbrace {
        return Err(Error::Invalid {
            message: "unclosed '{' block in nginx config".to_string(),
        });
    }
    if !current.is_empty() {
        items.push(NginxItem::Directive(current));
    }
    Ok(items)
}

pub(crate) fn parse_nginx_ast(input: &str) -> Result<Vec<NginxItem>> {
    let tokens = tokenize_nginx(input)?;
    let mut pos = 0;
    parse_nginx_items(&tokens, &mut pos, false)
}
