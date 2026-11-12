/// Fixture snapshots are written once per process: tests run concurrently and
/// rewriting a snapshot truncates a file another test is mmapping. The
/// directory is per-process so separate test binaries never share files.
pub fn snapshot(name: &str) -> std::path::PathBuf {
    static FIXTURES: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let dir = FIXTURES.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("aetia-cli-tests-{}", std::process::id()));
        aetia_fixtures::write_all(&dir).expect("fixtures");
        dir
    });
    dir.join(format!("{name}.aetia"))
}
