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

use tracing::error;

// Avoid musl's default allocator due to lackluster performance
// https://nickb.dev/blog/default-musl-allocator-considered-harmful-to-performance
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    if let Err(e) = pingap::run() {
        // stderr, and unbuffered: everything that can fail here can fail before
        // `logger_try_init`, in which case the `error!` below reaches nobody.
        eprintln!("{e}");
        error!(error = e.to_string());
        // Exit non-zero. Without this `pingap -t` reported success on a config
        // it had just refused to load, so `pingap -t && systemctl reload pingap`
        // reloaded anyway, and a supervisor could not tell a failed start from
        // a clean shutdown.
        std::process::exit(1);
    }
}
