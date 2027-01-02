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

//! Full Backup & Restore handlers (`/api/backup`, `/api/restore`, and
//! `/api/backup/auto*`).

use super::admin::ErrorResponse;
use http::StatusCode;
use pingap_core::HttpResponse;

mod auto;
mod bundle;

pub(crate) use auto::new_auto_backup_task;
pub(super) use auto::{
    handle_auto_backup_download_request, handle_auto_backup_restore_request,
    handle_auto_backup_run_request, handle_auto_backup_status_request,
};
pub(super) use bundle::{handle_backup_request, handle_restore_request};

static LOG_TARGET: &str = "main::admin_backup";

fn json_error(status: StatusCode, message: impl Into<String>) -> HttpResponse {
    HttpResponse::try_from_json_status(
        &ErrorResponse {
            message: message.into(),
        },
        status,
    )
    .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail"))
}

#[cfg(test)]
mod test_support {
    use pingap_config::{
        ConfigManager, MissingReference, new_file_config_manager,
    };
    use std::sync::Arc;

    pub(super) async fn setup_manager(
        toml: &str,
    ) -> (tempfile::TempDir, Arc<ConfigManager>) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, toml).unwrap();
        let manager =
            Arc::new(new_file_config_manager(file.to_str().unwrap()).unwrap());
        let parsed = manager.load_all().await.unwrap();
        let running = parsed.to_running_config(MissingReference::Keep).unwrap();
        manager.set_current_config(running);
        (dir, manager)
    }
}
