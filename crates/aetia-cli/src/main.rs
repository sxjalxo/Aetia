// Timestamp formatting/parsing is not wired into the CLI yet; a later task
// (rendering, spec Task 11) consumes format_rfc3339/format_time_of_day/parse_time.
// This crate is binary-only for now (see brief), so nothing outside `#[cfg(test)]`
// reaches these `pub` items yet.
#[expect(dead_code)]
mod time;

fn main() {
    println!("aetia");
}
