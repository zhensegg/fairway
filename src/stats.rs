//! One counter set per worker and configured upstream. Never key by user input.
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Non-cumulative microsecond buckets. Bucket 31 is the overflow bucket.
pub const LAT_BUCKETS: usize = 32;

pub fn lat_bucket(us: u64) -> usize {
    ((64 - us.saturating_sub(1).leading_zeros()) as usize).min(LAT_BUCKETS - 1)
}

#[derive(Default, Clone, serde::Serialize)]
pub struct Traffic {
    pub codes: BTreeMap<u16, u64>,
    pub proxy_codes: BTreeMap<u16, u64>,
    pub cancelled: u64,
    pub latency_us: u64,
    pub hist: [u64; LAT_BUCKETS],
}

impl Traffic {
    fn merge(&mut self, other: &Self) {
        for (code, count) in &other.codes {
            *self.codes.entry(*code).or_default() += count;
        }
        for (code, count) in &other.proxy_codes {
            *self.proxy_codes.entry(*code).or_default() += count;
        }
        self.cancelled += other.cancelled;
        self.latency_us += other.latency_us;
        for (a, b) in self.hist.iter_mut().zip(other.hist) {
            *a += b;
        }
    }

    pub fn responses(&self) -> u64 {
        self.hist.iter().sum()
    }

    pub fn errors(&self) -> u64 {
        self.codes.range(500..600).map(|(_, n)| n).sum()
    }

    pub fn percentile(&self, rank: u64) -> Option<u64> {
        let target = (self.responses() * rank).div_ceil(100);
        if target == 0 {
            return None;
        }
        let mut count = 0;
        for (i, n) in self.hist.iter().enumerate() {
            count += n;
            if count >= target {
                return (i < LAT_BUCKETS - 1).then_some(1 << i);
            }
        }
        None
    }
}

pub struct Shard {
    pub pools: Vec<Vec<std::sync::OnceLock<crate::pool::Pool>>>,
    pub lb: crate::lb::LbLocal,
    pub in_flight: AtomicUsize,
    pub host_requests: Vec<Vec<AtomicU64>>,
    pub host_active: Vec<Vec<AtomicUsize>>,
    // The final slot covers unmatched traffic. Update status, sum and histogram
    // together so a concurrent scrape cannot split one response across intervals.
    traffic: Vec<Mutex<Traffic>>,
}

impl Shard {
    pub fn new(topology: &[usize]) -> Self {
        let hosts = || {
            topology
                .iter()
                .map(|n| (0..*n).map(|_| AtomicUsize::new(0)).collect())
                .collect()
        };
        Self {
            pools: topology
                .iter()
                .map(|n| (0..*n).map(|_| std::sync::OnceLock::new()).collect())
                .collect(),
            lb: crate::lb::LbLocal::new(topology.len()),
            in_flight: AtomicUsize::new(0),
            host_requests: topology
                .iter()
                .map(|n| (0..*n).map(|_| AtomicU64::new(0)).collect())
                .collect(),
            host_active: hosts(),
            traffic: (0..=topology.len()).map(|_| Mutex::default()).collect(),
        }
    }

    pub fn start(&self) -> Observation<'_> {
        self.in_flight.fetch_add(1, Relaxed);
        Observation {
            shard: self,
            start: Instant::now(),
            index: self.traffic.len() - 1,
            finished: false,
        }
    }
}

/// Dropping an in-progress request (e.g. client cancellation) must release gauges.
pub struct Observation<'a> {
    shard: &'a Shard,
    start: Instant,
    index: usize,
    finished: bool,
}

impl Observation<'_> {
    pub fn route(&mut self, index: usize) {
        self.index = index;
    }
    pub fn finished(&self) -> bool {
        self.finished
    }

    pub fn finish(&mut self, code: u16, proxy: bool) {
        if self.finished {
            return;
        }
        let us = self.start.elapsed().as_micros() as u64;
        let mut t = self.shard.traffic[self.index].lock().unwrap();
        *t.codes.entry(code).or_default() += 1;
        if proxy {
            *t.proxy_codes.entry(code).or_default() += 1;
        }
        t.latency_us += us;
        t.hist[lat_bucket(us)] += 1;
        self.finished = true;
        self.shard.in_flight.fetch_sub(1, Relaxed);
    }
}

impl Drop for Observation<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.shard.traffic[self.index].lock().unwrap().cancelled += 1;
            self.shard.in_flight.fetch_sub(1, Relaxed);
        }
    }
}

pub struct Active<'a>(&'a AtomicUsize);

impl<'a> Active<'a> {
    pub fn new(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Relaxed);
        Self(counter)
    }
}
impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

pub struct Registry {
    pub shards: Vec<Arc<Shard>>,
    pub generation: String,
}

impl Registry {
    pub fn new(workers: usize, topology: &[usize]) -> Self {
        Self {
            shards: (0..workers)
                .map(|_| Arc::new(Shard::new(topology)))
                .collect(),
            generation: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
                .to_string(),
        }
    }

    pub fn total_in_flight(&self) -> usize {
        self.shards.iter().map(|s| s.in_flight.load(Relaxed)).sum()
    }

    pub fn snapshot(&self) -> (Traffic, Vec<Traffic>) {
        let mut total = Traffic::default();
        let mut groups = vec![Traffic::default(); self.shards[0].traffic.len()];
        for shard in &self.shards {
            for (group, src) in groups.iter_mut().zip(&shard.traffic) {
                let t = src.lock().unwrap().clone();
                group.merge(&t);
            }
        }
        for group in &groups {
            total.merge(group);
        }
        (total, groups)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bucket_bounds() {
        for (us, b) in [
            (0, 0),
            (1, 0),
            (2, 1),
            (3, 2),
            (4, 2),
            (1025, 11),
            (u64::MAX, 31),
        ] {
            assert_eq!(lat_bucket(us), b);
        }
        let mut t = Traffic::default();
        assert_eq!(t.percentile(95), None);
        t.hist[2] = 19;
        t.hist[10] = 1;
        assert_eq!(t.percentile(95), Some(4));
        assert_eq!(t.percentile(99), Some(1024));
    }
    #[test]
    fn outcomes_are_counted_once() {
        let registry = Registry::new(2, &[1]);
        for s in &registry.shards {
            let mut r = s.start();
            r.route(0);
            r.finish(503, true);
            r.finish(200, false);
            drop(s.start());
        }
        let (all, groups) = registry.snapshot();
        assert_eq!(registry.total_in_flight(), 0);
        assert_eq!(all.errors(), 2);
        assert_eq!(all.responses(), 2);
        assert_eq!(groups[0].proxy_codes[&503], 2);
        assert_eq!(groups[1].cancelled, 2);
    }
}
