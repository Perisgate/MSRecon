use core_processing::Monitor;
use std::{
    io::{self, Write},
    time::Duration,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let ms: u64 = args.next().as_deref().unwrap_or("1000").parse()?;
    let sensitivity = args.next().as_deref().unwrap_or("1").parse()?;
    let count: u64 = args.next().as_deref().unwrap_or("0").parse()?;
    if !(250..=3600000).contains(&ms) || args.next().is_some() {
        return Err("usage: msrecon-monitor [interval_ms (250..3600000)] [sensitivity] [count (0 for continuous)]".into());
    }
    let mut monitor = Monitor::new(sensitivity)?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    loop {
        let report = monitor.next_report(Duration::from_millis(ms));
        serde_json::to_writer(&mut out, &report)?;
        out.write_all(b"\n")?;
        out.flush()?;
        if report.sample == count {
            break;
        }
    }
    Ok(())
}
