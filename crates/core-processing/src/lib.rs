mod detector;
use detector::History;
pub use detector::{Finding, WARMUP};
use process::Identity;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use sysinfo::{Disks, Networks, System};

#[derive(Serialize, Default)]
pub struct Resource {
    pub metrics: BTreeMap<&'static str, f64>,
    pub findings: Vec<Finding>,
    pub process: Option<Identity>,
    pub domains: BTreeSet<&'static str>,
    pub events: Vec<&'static str>,
}

#[derive(Serialize)]
pub struct Report {
    pub version: u8,
    pub timestamp_ms: u128,
    pub elapsed_s: f64,
    pub sample: u64,
    pub resources: BTreeMap<String, Resource>,
    pub exited: Vec<Identity>,
    pub affected_domains: BTreeSet<&'static str>,
    pub warnings: Vec<&'static str>,
}

#[derive(Default)]
struct State {
    history: BTreeMap<&'static str, History>,
    identity: Option<Identity>,
    had_tcp: Option<bool>,
}

struct Group<'a> {
    state: &'a mut State,
    out: &'a mut Resource,
    seconds: f64,
    sensitivity: f64,
}

impl Group<'_> {
    fn gauge(&mut self, key: &'static str, value: f64, limit: Option<f64>) {
        self.out.metrics.insert(key, value);
        if let Some(f) =
            self.state
                .history
                .entry(key)
                .or_default()
                .observe(key, value, self.sensitivity, limit)
        {
            self.out.findings.push(f);
        }
    }
    fn counter(&mut self, key: &'static str, total: u64) {
        if let Some(rate) = self
            .state
            .history
            .entry(key)
            .or_default()
            .rate(total, self.seconds)
        {
            self.gauge(key, rate, None);
        }
    }
}

pub struct Monitor {
    system: System,
    disks: Disks,
    networks: Networks,
    previous: Instant,
    states: BTreeMap<String, State>,
    sample: u64,
    sensitivity: f64,
}

impl Monitor {
    pub fn new(sensitivity: f64) -> Result<Self, &'static str> {
        if !(0.1..=100.).contains(&sensitivity) {
            return Err("sensitivity must be 0.1..100");
        }
        let mut m = Self {
            system: System::new(),
            disks: Disks::new(),
            networks: Networks::new(),
            previous: Instant::now(),
            states: BTreeMap::new(),
            sample: 0,
            sensitivity,
        };
        m.collect();
        Ok(m)
    }

    pub fn next_report(&mut self, interval: Duration) -> Report {
        std::thread::sleep(
            interval
                .max(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL)
                .max(Duration::from_millis(250))
                .saturating_sub(self.previous.elapsed()),
        );
        self.collect()
    }

    fn collect(&mut self) -> Report {
        self.system.refresh_cpu_usage();
        self.system.refresh_memory();
        process::refresh(&mut self.system);
        self.networks.refresh(true);
        self.disks.refresh(true);
        let now = Instant::now();
        let seconds = now.duration_since(self.previous).as_secs_f64().max(1e-6);
        self.previous = now;
        let mut resources = BTreeMap::new();
        let mut warnings = vec![];
        let mut old = std::mem::take(&mut self.states);
        macro_rules! group {
            ($key:expr) => {{
                let key: String = $key;
                let state = old.remove(&key).unwrap_or_default();
                Group {
                    state: self.states.entry(key.clone()).or_insert(state),
                    out: resources.entry(key).or_default(),
                    seconds,
                    sensitivity: self.sensitivity,
                }
            }};
        }
        if self.system.cpus().is_empty() {
            warnings.push("cpu unavailable");
        } else if self.sample > 0 {
            group!("cpu".into()).gauge("cpu_pct", self.system.global_cpu_usage() as f64, Some(90.));
        }
        if self.system.total_memory() == 0 {
            warnings.push("memory unavailable");
        } else {
            let mut mem = group!("memory".into());
            for (key, value) in memory::sample(&self.system) {
                mem.gauge(key, value, (key == "used_pct").then_some(90.));
            }
        }
        if self.networks.list().is_empty() {
            warnings.push("network unavailable");
        }
        for (name, counters) in network::sample(&self.networks) {
            let mut net = group!(format!("network/{name}"));
            for (key, total) in counters {
                net.counter(key, total);
            }
        }
        if disk::sample(&self.disks).next().is_none() {
            warnings.push("disk unavailable");
        }
        for volume in disk::sample(&self.disks) {
            let mut disk = group!(format!("disk/{}", volume.mount));
            disk.gauge("used_pct", volume.used_pct, Some(90.));
            disk.out
                .metrics
                .insert("available_bytes", volume.available_bytes as f64);
            disk.counter("read_bytes_s", volume.read);
            disk.counter("write_bytes_s", volume.written);
        }
        let tcp = network::TcpTable::read();
        if tcp.is_none() {
            warnings.push("per-process TCP unavailable");
        }
        let mut starts = 0;
        for p in process::sample(&self.system) {
            let id = p.identity;
            let mut proc = group!(format!("process/{}/{}", id.pid, id.started_unix));
            if let Some(prev) = &proc.state.identity {
                if prev.ppid != id.ppid {
                    proc.out.events.push("parent_changed");
                }
                if prev.name != id.name || prev.inline_code != id.inline_code {
                    proc.out.events.push("execution_changed");
                }
                proc.gauge("cpu_pct", p.cpu, Some(90.));
            } else if self.sample > 0 {
                starts += 1;
                proc.out.events.push("first_seen");
            }
            if id.interpreter
                && (!proc.out.events.is_empty()
                    || (self.sample == 1 && id.inline_code && id.no_tty == Some(true)))
            {
                proc.out.events.push("interpreter");
                if id.inline_code {
                    proc.out.events.push("inline_code");
                }
                if id.no_tty == Some(true) {
                    proc.out.events.push("no_tty");
                }
            }
            if let Some((active, listeners)) = tcp.as_ref().and_then(|table| table.counts(id.pid)) {
                proc.gauge("tcp_established", active as f64, None);
                proc.gauge("tcp_listeners", listeners as f64, None);
                let has_tcp = active + listeners > 0;
                if id.interpreter
                    && has_tcp
                    && (proc.state.had_tcp != Some(true)
                        || proc.out.events.contains(&"interpreter")
                        || self.sample == 1)
                {
                    proc.out.events.push("interpreter_with_tcp");
                }
                proc.state.had_tcp = Some(has_tcp);
            } else if tcp.is_some() && !warnings.contains(&"partial TCP visibility") {
                warnings.push("partial TCP visibility");
            }
            proc.state.identity = Some(id.clone());
            proc.out.process = Some(id);
            proc.gauge("rss_bytes", p.rss as f64, None);
            proc.counter("read_bytes_s", p.read);
            proc.counter("write_bytes_s", p.written);
        }
        // group! removes state from old, so create the summary before consuming old.
        let mut summary = group!("process".into());
        let exited: Vec<_> = old.into_values().filter_map(|s| s.identity).collect();
        if self.system.processes().is_empty() {
            warnings.push("process list unavailable");
        }
        summary.gauge("process_count", self.system.processes().len() as f64, None);
        if self.sample > 0 {
            summary.gauge("starts", starts as f64, None);
            summary.gauge("exits", exited.len() as f64, None);
        }
        let mut affected_domains = BTreeSet::new();
        for (key, r) in &mut resources {
            r.correlate(key);
            affected_domains.extend(&r.domains);
        }
        let report = Report {
            version: 1,
            timestamp_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            elapsed_s: seconds,
            sample: self.sample,
            resources,
            exited,
            affected_domains,
            warnings,
        };
        self.sample += 1;
        report
    }
}

impl Resource {
    fn correlate(&mut self, key: &str) {
        for f in &self.findings {
            let domain = match f.metric {
                "cpu_pct" => "cpu",
                "rss_bytes" | "used_bytes" | "swap_bytes" => "memory",
                "used_pct" if key == "memory" => "memory",
                "used_pct" | "read_bytes_s" | "write_bytes_s" => "disk",
                "process_count" | "starts" | "exits" => "process",
                _ => "network",
            };
            self.domains.insert(domain);
        }
        if self.events.contains(&"interpreter_with_tcp") {
            self.domains.insert("network");
        }
        if self.process.is_some()
            && (!self.domains.is_empty() || self.events.contains(&"interpreter"))
        {
            self.domains.insert("process");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn joins_signals_on_one_process() {
        let mut r = Resource {
            process: Some(Identity {
                pid: 10,
                ppid: Some(1),
                started_unix: 100,
                name: "sh".into(),
                interpreter: true,
                inline_code: true,
                no_tty: Some(true),
                module_root: None,
            }),
            events: vec!["interpreter_with_tcp"],
            ..Resource::default()
        };
        for metric in ["rss_bytes", "cpu_pct", "write_bytes_s"] {
            r.findings.push(Finding {
                metric,
                reason: "spike",
                value: 10.,
                threshold: 9.,
                baseline: Some(2.),
            });
        }
        r.correlate("process/10/100");
        assert_eq!(
            r.domains,
            BTreeSet::from(["cpu", "memory", "disk", "network", "process"])
        );
    }
}
