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

use super::Request;
use super::types::{
    EMPTY_EPOCH, HIST_LEN, HOT_SLOTS, TIER_BUCKETS, TIER_COUNT, latency_slot,
    status_class, tier_epoch,
};
use crate::top_n::{TopStat, UaCategory};
use parking_lot::Mutex;
use std::mem::size_of;

#[derive(Default, Clone, Copy)]
pub(super) struct GlobalDelta {
    pub(super) requests: u64,
    pub(super) status: [u64; 4],
    pub(super) rx_bytes: u64,
    pub(super) tx_bytes: u64,
    pub(super) latency_count: u64,
    pub(super) latency_sum: u64,
    pub(super) latency_max: u64,
    pub(super) histogram: [u64; HIST_LEN],
    pub(super) llm_prompt_tokens: u64,
    pub(super) llm_completion_tokens: u64,
    pub(super) ua_categories: [TopStat; UaCategory::COUNT],
}

impl GlobalDelta {
    pub(super) fn add(&mut self, req: &Request<'_>) {
        self.requests += 1;
        if let Some(class) = status_class(req.status) {
            self.status[class] += 1;
        }
        self.rx_bytes += req.rx_bytes;
        self.tx_bytes += req.tx_bytes;
        if let Some(latency) = req.latency {
            self.latency_count += 1;
            self.latency_sum += latency;
            self.latency_max = self.latency_max.max(latency);
            self.histogram[latency_slot(latency)] += 1;
        }
        self.llm_prompt_tokens += req.llm_prompt_tokens;
        self.llm_completion_tokens += req.llm_completion_tokens;
        let ua = &mut self.ua_categories[req.ua_category as usize];
        ua.requests += 1;
        if req.is_error {
            ua.errors += 1;
        }
        ua.bytes += req.tx_bytes;
    }
}

pub(super) struct GlobalHotSlot {
    pub(super) epoch: u64,
    pub(super) dirty: bool,
    pub(super) delta: GlobalDelta,
}

impl Default for GlobalHotSlot {
    fn default() -> Self {
        Self {
            epoch: EMPTY_EPOCH,
            dirty: false,
            delta: GlobalDelta::default(),
        }
    }
}

impl GlobalHotSlot {
    pub(super) fn add(&mut self, req: &Request<'_>) {
        self.dirty = true;
        self.delta.add(req);
    }

    pub(super) fn take_if_dirty(&mut self) -> Option<(u64, GlobalDelta)> {
        if self.epoch == EMPTY_EPOCH || !self.dirty {
            return None;
        }
        self.dirty = false;
        Some((self.epoch, std::mem::take(&mut self.delta)))
    }
}

#[repr(align(128))]
pub(super) struct GlobalHotShard(pub(super) Mutex<[GlobalHotSlot; HOT_SLOTS]>);

impl Default for GlobalHotShard {
    fn default() -> Self {
        Self(Mutex::new(std::array::from_fn(|_| {
            GlobalHotSlot::default()
        })))
    }
}

#[derive(Clone, Copy)]
pub(super) struct GlobalHistBucket {
    pub(super) epoch: u64,
    pub(super) requests: u64,
    pub(super) status: [u64; 4],
    pub(super) rx_bytes: u64,
    pub(super) tx_bytes: u64,
    pub(super) latency_count: u64,
    pub(super) latency_sum: u64,
    pub(super) latency_max: u64,
    pub(super) histogram: [u64; HIST_LEN],
    pub(super) llm_prompt_tokens: u64,
    pub(super) llm_completion_tokens: u64,
    pub(super) ua_categories: [TopStat; UaCategory::COUNT],
}

impl Default for GlobalHistBucket {
    fn default() -> Self {
        Self {
            epoch: EMPTY_EPOCH,
            requests: 0,
            status: [0; 4],
            rx_bytes: 0,
            tx_bytes: 0,
            latency_count: 0,
            latency_sum: 0,
            latency_max: 0,
            histogram: [0; HIST_LEN],
            llm_prompt_tokens: 0,
            llm_completion_tokens: 0,
            ua_categories: [TopStat::default(); UaCategory::COUNT],
        }
    }
}

#[derive(Default, Clone, Copy)]
pub(super) struct EntityDelta {
    pub(super) requests: u64,
    pub(super) err_a: u64,
    pub(super) err_b: u64,
    pub(super) rx_bytes: u64,
    pub(super) tx_bytes: u64,
    pub(super) latency_count: u64,
    pub(super) latency_sum: u64,
    pub(super) latency_max: u64,
    pub(super) llm_prompt_tokens: u64,
    pub(super) llm_completion_tokens: u64,
}

impl EntityDelta {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn add(
        &mut self,
        err_a: u64,
        err_b: u64,
        rx_bytes: u64,
        tx_bytes: u64,
        latency: Option<u64>,
        prompt_tokens: u64,
        completion_tokens: u64,
    ) {
        self.requests += 1;
        self.err_a += err_a;
        self.err_b += err_b;
        self.rx_bytes += rx_bytes;
        self.tx_bytes += tx_bytes;
        if let Some(ms) = latency {
            self.latency_count += 1;
            self.latency_sum += ms;
            self.latency_max = self.latency_max.max(ms);
        }
        self.llm_prompt_tokens += prompt_tokens;
        self.llm_completion_tokens += completion_tokens;
    }
}

pub(super) struct EntityHotSlot {
    pub(super) epoch: u64,
    pub(super) dirty: bool,
    pub(super) delta: EntityDelta,
}

impl Default for EntityHotSlot {
    fn default() -> Self {
        Self {
            epoch: EMPTY_EPOCH,
            dirty: false,
            delta: EntityDelta::default(),
        }
    }
}

impl EntityHotSlot {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn add(
        &mut self,
        err_a: u64,
        err_b: u64,
        rx_bytes: u64,
        tx_bytes: u64,
        latency: Option<u64>,
        prompt_tokens: u64,
        completion_tokens: u64,
    ) {
        self.dirty = true;
        self.delta.add(
            err_a,
            err_b,
            rx_bytes,
            tx_bytes,
            latency,
            prompt_tokens,
            completion_tokens,
        );
    }

    pub(super) fn take_if_dirty(&mut self) -> Option<(u64, EntityDelta)> {
        if self.epoch == EMPTY_EPOCH || !self.dirty {
            return None;
        }
        self.dirty = false;
        Some((self.epoch, std::mem::take(&mut self.delta)))
    }
}

#[repr(align(128))]
pub(super) struct EntityHotShard(pub(super) Mutex<[EntityHotSlot; HOT_SLOTS]>);

impl Default for EntityHotShard {
    fn default() -> Self {
        Self(Mutex::new(std::array::from_fn(|_| {
            EntityHotSlot::default()
        })))
    }
}

#[derive(Clone, Copy)]
pub(super) struct EntityHistBucket {
    pub(super) epoch: u64,
    pub(super) requests: u64,
    pub(super) err_a: u64,
    pub(super) err_b: u64,
    pub(super) rx_bytes: u64,
    pub(super) tx_bytes: u64,
    pub(super) latency_count: u64,
    pub(super) latency_sum: u64,
    pub(super) latency_max: u64,
    pub(super) llm_prompt_tokens: u64,
    pub(super) llm_completion_tokens: u64,
}

impl Default for EntityHistBucket {
    fn default() -> Self {
        Self {
            epoch: EMPTY_EPOCH,
            requests: 0,
            err_a: 0,
            err_b: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            latency_count: 0,
            latency_sum: 0,
            latency_max: 0,
            llm_prompt_tokens: 0,
            llm_completion_tokens: 0,
        }
    }
}

pub(super) trait HistBucket: Default + Copy {
    type Delta: Copy;
    fn epoch(&self) -> u64;
    fn set_epoch(&mut self, epoch: u64);
    fn merge(&mut self, delta: &Self::Delta);
    fn is_empty(&self) -> bool;
}

impl HistBucket for GlobalHistBucket {
    type Delta = GlobalDelta;

    fn epoch(&self) -> u64 {
        self.epoch
    }

    fn set_epoch(&mut self, epoch: u64) {
        self.epoch = epoch;
    }

    fn merge(&mut self, d: &GlobalDelta) {
        self.requests += d.requests;
        for (dst, src) in self.status.iter_mut().zip(&d.status) {
            *dst += src;
        }
        self.rx_bytes += d.rx_bytes;
        self.tx_bytes += d.tx_bytes;
        self.latency_count += d.latency_count;
        self.latency_sum += d.latency_sum;
        self.latency_max = self.latency_max.max(d.latency_max);
        for (dst, src) in self.histogram.iter_mut().zip(&d.histogram) {
            *dst += src;
        }
        self.llm_prompt_tokens += d.llm_prompt_tokens;
        self.llm_completion_tokens += d.llm_completion_tokens;
        for (dst, src) in self.ua_categories.iter_mut().zip(&d.ua_categories) {
            dst.requests += src.requests;
            dst.errors += src.errors;
            dst.bytes += src.bytes;
        }
    }

    fn is_empty(&self) -> bool {
        self.requests == 0
            && self.rx_bytes == 0
            && self.tx_bytes == 0
            && self.latency_count == 0
            && self.llm_prompt_tokens == 0
            && self.llm_completion_tokens == 0
            && self.ua_categories.iter().all(|c| c.requests == 0)
    }
}

impl HistBucket for EntityHistBucket {
    type Delta = EntityDelta;

    fn epoch(&self) -> u64 {
        self.epoch
    }

    fn set_epoch(&mut self, epoch: u64) {
        self.epoch = epoch;
    }

    fn merge(&mut self, d: &EntityDelta) {
        self.requests += d.requests;
        self.err_a += d.err_a;
        self.err_b += d.err_b;
        self.rx_bytes += d.rx_bytes;
        self.tx_bytes += d.tx_bytes;
        self.latency_count += d.latency_count;
        self.latency_sum += d.latency_sum;
        self.latency_max = self.latency_max.max(d.latency_max);
        self.llm_prompt_tokens += d.llm_prompt_tokens;
        self.llm_completion_tokens += d.llm_completion_tokens;
    }

    fn is_empty(&self) -> bool {
        self.requests == 0
            && self.err_a == 0
            && self.err_b == 0
            && self.rx_bytes == 0
            && self.tx_bytes == 0
            && self.latency_count == 0
            && self.llm_prompt_tokens == 0
            && self.llm_completion_tokens == 0
    }
}

pub(super) struct HistRing<B> {
    buckets: Box<[B]>,
}

impl<B: HistBucket> HistRing<B> {
    pub(super) fn new(len: usize) -> Self {
        Self {
            buckets: vec![B::default(); len].into_boxed_slice(),
        }
    }

    pub(super) fn merge(&mut self, epoch: u64, delta: &B::Delta) {
        let idx = (epoch as usize) % self.buckets.len();
        let slot = &mut self.buckets[idx];
        let existing = slot.epoch();
        if existing == EMPTY_EPOCH || existing < epoch {
            *slot = B::default();
            slot.set_epoch(epoch);
        } else if existing > epoch {
            return;
        }
        slot.merge(delta);
    }

    pub(super) fn get(&self, epoch: u64) -> Option<&B> {
        let slot = &self.buckets[(epoch as usize) % self.buckets.len()];
        (slot.epoch() == epoch).then_some(slot)
    }

    pub(super) fn iter_valid(&self, min_epoch: u64, max_epoch: u64) -> Vec<&B> {
        let mut items: Vec<&B> = self
            .buckets
            .iter()
            .filter(|b| {
                let ep = b.epoch();
                ep != EMPTY_EPOCH
                    && ep >= min_epoch
                    && ep <= max_epoch
                    && !b.is_empty()
            })
            .collect();
        items.sort_by_key(|b| b.epoch());
        items
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.buckets.len() * size_of::<B>()
    }
}

pub(super) struct TierHistory<B> {
    pub(super) tiers: [HistRing<B>; TIER_COUNT],
    pub(super) persist_dirty: bool,
}

impl<B: HistBucket> TierHistory<B> {
    pub(super) fn new() -> Self {
        Self {
            tiers: std::array::from_fn(|t| HistRing::new(TIER_BUCKETS[t])),
            persist_dirty: false,
        }
    }

    pub(super) fn merge_epoch10(&mut self, epoch10: u64, delta: &B::Delta) {
        for (tier_idx, ring) in self.tiers.iter_mut().enumerate() {
            ring.merge(tier_epoch(epoch10, tier_idx), delta);
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.tiers.iter().map(HistRing::heap_bytes).sum()
    }
}
