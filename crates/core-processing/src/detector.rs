use serde::Serialize;
use std::collections::VecDeque;

pub const WARMUP: usize = 8;
const WINDOW: usize = 60;

#[derive(Serialize, Debug)]
pub struct Finding {
    pub metric: &'static str,
    pub reason: &'static str,
    pub value: f64,
    pub baseline: Option<f64>,
    pub threshold: f64,
}

#[derive(Default)]
pub struct History {
    values: VecDeque<f64>,
    counter: Option<u64>,
}

fn median(xs: &mut [f64]) -> f64 {
    let mid = xs.len() / 2;
    let even = xs.len().is_multiple_of(2);
    let (left, center, _) = xs.select_nth_unstable_by(mid, f64::total_cmp);
    if even {
        return (*center + left.iter().copied().max_by(f64::total_cmp).unwrap()) / 2.;
    }
    *center
}

fn floor(metric: &str) -> f64 {
    match metric {
        "used_pct" => 0.1,
        "cpu_pct" => 0.5,
        "tcp_established" | "tcp_listeners" => 1.,
        "process_count" | "starts" | "exits" => 2.,
        s if s.ends_with("packets_s") => 1.,
        s if s.ends_with("bytes_s") => 1024.,
        _ => 65536.,
    }
}

impl History {
    pub fn rate(&mut self, current: u64, seconds: f64) -> Option<f64> {
        let previous = self.counter.replace(current)?;
        match current.checked_sub(previous) {
            Some(delta) => Some(delta as f64 / seconds),
            None => {
                self.values.clear();
                None
            }
        }
    }

    pub fn observe(
        &mut self,
        metric: &'static str,
        value: f64,
        sensitivity: f64,
        limit: Option<f64>,
    ) -> Option<Finding> {
        let mut finding = limit.filter(|&n| value >= n).map(|threshold| Finding {
            metric,
            reason: "high_usage",
            value,
            baseline: None,
            threshold,
        });
        if finding.is_none() && self.values.len() >= WARMUP {
            let mut buf = [0.; WINDOW];
            let data = &mut buf[..self.values.len()];
            for (dst, src) in data.iter_mut().zip(&self.values) {
                *dst = *src;
            }
            let baseline = median(data);
            for x in data.iter_mut() {
                *x = (*x - baseline).abs();
            }
            let mad = median(data);
            let delta = floor(metric).max(4. * 1.4826 * mad) / sensitivity;
            let threshold = baseline + delta;
            if value >= threshold {
                finding = Some(Finding {
                    metric,
                    reason: "spike",
                    value,
                    baseline: Some(baseline),
                    threshold,
                });
            } else if value >= baseline + delta / 2.
                && self
                    .values
                    .iter()
                    .rev()
                    .take(2)
                    .all(|&v| v >= baseline + delta / 2.)
            {
                finding = Some(Finding {
                    metric,
                    reason: "sustained_rise",
                    value,
                    baseline: Some(baseline),
                    threshold: baseline + delta / 2.,
                });
            }
        }
        if self.values.len() == WINDOW {
            self.values.pop_front();
        }
        self.values.push_back(value);
        finding
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stable_then_subtle_rise() {
        let mut h = History::default();
        for _ in 0..100 {
            assert!(h.observe("cpu_pct", 5., 1., None).is_none());
        }
        for _ in 0..2 {
            assert!(h.observe("cpu_pct", 5.3, 1., None).is_none());
        }
        assert_eq!(
            h.observe("cpu_pct", 5.3, 1., None).unwrap().reason,
            "sustained_rise"
        );
        assert_eq!(
            h.observe("cpu_pct", 5.6, 1., None).unwrap().baseline,
            Some(5.)
        );
    }
    #[test]
    fn rate_skips_initial_and_reset() {
        let mut h = History::default();
        assert_eq!(h.rate(200, 1.), None);
        assert_eq!(h.rate(300, 2.), Some(50.));
        assert_eq!(h.rate(1, 1.), None);
        assert_eq!(h.rate(2, 1.), Some(1.));
    }
}

#[test]
fn sensitivity_and_high_usage() {
    let mut h = History::default();
    assert_eq!(
        h.observe("cpu_pct", 90., 1., Some(90.)).unwrap().reason,
        "high_usage"
    );
    for _ in 0..WARMUP {
        h.observe("cpu_pct", 2., 1., None);
    }
    assert!(h.observe("cpu_pct", 2.1, 1., None).is_none());
    assert_eq!(
        h.observe("cpu_pct", 2.1, 10., None).unwrap().reason,
        "spike"
    );
}
