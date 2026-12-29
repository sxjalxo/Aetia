use crate::graph::{Columns, NONE_U32};

/// Builds the three lookup indexes. Each is a pair of parallel arrays sorted
/// so that lookup is a binary search and the result is a contiguous slice.
pub(crate) fn build_indexes(cols: &mut Columns) {
    // Path: sorted by (string bytes, node id) so lookup compares text, not ids.
    let mut path: Vec<(u32, u32)> = cols
        .node_path
        .iter()
        .enumerate()
        .filter(|(_, &sid)| sid != NONE_U32)
        .map(|(n, &sid)| (sid, n as u32))
        .chain(cols.name_rows.iter().map(|r| (r.name, r.node)))
        .collect();
    path.sort_unstable_by(|a, b| {
        string_at(cols, a.0)
            .cmp(string_at(cols, b.0))
            .then(a.1.cmp(&b.1))
    });
    // The first name of a file with several is in both lists.
    path.dedup();
    cols.path_index_key = path.iter().map(|e| e.0).collect();
    cols.path_index_node = path.iter().map(|e| e.1).collect();

    let mut pid: Vec<(u32, u32)> = cols
        .node_pid
        .iter()
        .enumerate()
        .filter(|(_, &p)| p != NONE_U32)
        .map(|(n, &p)| (p, n as u32))
        .collect();
    pid.sort_unstable();
    cols.pid_index_key = pid.iter().map(|e| e.0).collect();
    cols.pid_index_node = pid.iter().map(|e| e.1).collect();

    let mut entity: Vec<(u128, u32)> = cols
        .node_entity
        .iter()
        .enumerate()
        .map(|(n, &e)| (e, n as u32))
        .collect();
    entity.sort_unstable();
    cols.entity_index_key = entity.iter().map(|e| e.0).collect();
    cols.entity_index_node = entity.iter().map(|e| e.1).collect();
}

pub(crate) fn string_at(cols: &Columns, sid: u32) -> &str {
    let i = sid as usize;
    if sid == NONE_U32 || i + 1 >= cols.string_offsets.len() {
        return "";
    }
    let start = cols.string_offsets[i] as usize;
    let end = cols.string_offsets[i + 1] as usize;
    &cols.string_blob[start..end]
}
