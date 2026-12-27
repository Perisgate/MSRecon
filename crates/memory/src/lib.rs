use sysinfo::System;

pub fn sample(system: &System) -> Vec<(&'static str, f64)> {
    let mut values = vec![
        ("used_bytes", system.used_memory() as f64),
        ("swap_bytes", system.used_swap() as f64),
    ];
    if system.total_memory() > 0 {
        values.push((
            "used_pct",
            100. * system.used_memory() as f64 / system.total_memory() as f64,
        ));
    }
    values
}
