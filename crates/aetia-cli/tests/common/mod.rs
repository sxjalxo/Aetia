/// Fixture snapshots are written once per process, since no test changes them.
/// The directory is per-process so separate test binaries never share files.
pub fn snapshot(name: &str) -> std::path::PathBuf {
    static FIXTURES: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let dir = FIXTURES.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("aetia-cli-tests-{}", std::process::id()));
        aetia_fixtures::write_all(&dir).expect("fixtures");
        dir
    });
    dir.join(format!("{name}.aetia"))
}
