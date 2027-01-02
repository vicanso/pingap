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

//! Stateless MCP Streamable HTTP endpoint (`POST <admin_path>/api/mcp`) for
//! inspecting and managing Pingap configuration with explicit opt-in and
//! admin-plugin / restart safety boundaries.

mod definitions;
mod protocol;
mod read_tools;
#[cfg(test)]
mod tests;
mod write_tools;

pub(super) use protocol::handle_mcp_request;
