use sysinfo::Disks;

pub struct Volume {
    pub mount: String,
    pub used_pct: f64,
    pub available_bytes: u64,
    pub read: u64,
    pub written: u64,
}

pub fn sample(disks: &Disks) -> impl Iterator<Item = Volume> {
    disks
        .list()
        .iter()
        .filter(|disk| disk.total_space() > 0)
        .map(|disk| {
            let io = disk.usage();
            Volume {
                mount: disk.mount_point().to_string_lossy().into_owned(),
                used_pct: 100. * (1. - disk.available_space() as f64 / disk.total_space() as f64),
                available_bytes: disk.available_space(),
                read: io.total_read_bytes,
                written: io.total_written_bytes,
            }
        })
}
