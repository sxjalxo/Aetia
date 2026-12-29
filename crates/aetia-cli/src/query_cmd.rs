use std::io::Write;
use std::path::Path as FsPath;

use aetia_graph::Graph;
use aetia_model::{NodeId, Timestamp};
use aetia_query::{
    ancestors, default_forward_observation_time, default_observation_time, descendants, impact,
    path as path_query, why, Budgets,
};

use crate::cli::{BudgetArgs, CliError, ExitCode, Format};
use crate::render::dot::{render_dot_path, render_dot_subgraph};
use crate::render::graphml::{graphml_subgraph, render_graphml_path, wrap_graphml_graphs};
use crate::render::json::{render_json_path, subgraph_json, wrap_json_results};
use crate::render::text::{render_text_path, render_text_subgraph};
use crate::render::PathQuery;
use crate::selector::{resolve, Selector};
use crate::time::parse_time;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryKind {
    Why,
    Ancestors,
    Descendants,
    Impact,
}

impl QueryKind {
    pub fn name(&self) -> &'static str {
        match self {
            QueryKind::Why => "why",
            QueryKind::Ancestors => "ancestors",
            QueryKind::Descendants => "descendants",
            QueryKind::Impact => "impact",
        }
    }

    fn is_forward(&self) -> bool {
        matches!(self, QueryKind::Descendants | QueryKind::Impact)
    }

    /// The last instant an answer asked about `at` may tell of. One that looks
    /// back ends there. One that looks forward has no end.
    pub(crate) fn until(&self, at: Timestamp) -> Option<Timestamp> {
        (!self.is_forward()).then_some(at)
    }
}

impl From<BudgetArgs> for Budgets {
    fn from(a: BudgetArgs) -> Self {
        Budgets {
            max_nodes: a.max_nodes,
            max_edges: a.max_edges,
            max_depth: a.max_depth,
        }
    }
}

/// Open a snapshot for a query, checking every section first when asked. The
/// renderers read the outcome back from `Graph::verified`, so an answer cannot
/// claim a check that did not happen.
fn open(snapshot: &FsPath, verify: bool) -> Result<Graph, CliError> {
    let g = Graph::open(snapshot)?;
    if verify {
        g.verify_all()?;
    }
    Ok(g)
}

/// Run one of the four closure queries and render it.
///
/// A selector may name several nodes — a re-created path is two entities — and
/// every one of them is explained. Silently picking one would be convenient
/// and false.
#[allow(clippy::too_many_arguments)] // signature fixed by the CLI contract: one parameter per flag
pub fn run_closure_query(
    snapshot: &FsPath,
    kind: QueryKind,
    selector: &str,
    node: Option<u32>,
    host: Option<&str>,
    at: Option<&str>,
    budgets: BudgetArgs,
    format: Format,
    fail_on_truncated: bool,
    verify: bool,
    stats: bool,
) -> Result<(String, ExitCode), CliError> {
    let g = open(snapshot, verify)?;
    let answer = closure_answer(
        &g,
        kind,
        selector,
        node,
        host,
        at,
        budgets,
        format,
        fail_on_truncated,
        stats,
    );
    // Ahead of the answer's own error: on a corrupt snapshot "no match" can
    // mean the match was dropped, and that is not the query finding nothing.
    g.check_reads()?;
    answer
}

#[allow(clippy::too_many_arguments)] // `run_closure_query`'s, with the graph opened
fn closure_answer(
    g: &Graph,
    kind: QueryKind,
    selector: &str,
    node: Option<u32>,
    host: Option<&str>,
    at: Option<&str>,
    budgets: BudgetArgs,
    format: Format,
    fail_on_truncated: bool,
    stats: bool,
) -> Result<(String, ExitCode), CliError> {
    let sel = Selector::parse(selector)?;
    let targets = resolve(g, &sel, host, node)?;
    let matched = targets.len();

    let mut rendered = String::new();
    let mut complete = true;
    let mut json_results = Vec::new();
    // GraphML follows the JSON pattern, not DOT's: two `<graphml>` documents
    // concatenated are not an XML document, so fragments accumulate and are
    // wrapped once.
    let mut graphml_graphs = Vec::new();
    let mut graphml_replaced = crate::render::graphml::Replaced::default();

    for target in targets {
        let when = match at {
            Some(text) => parse_time(text)?,
            None if kind.is_forward() => default_forward_observation_time(g, target),
            None => default_observation_time(g, target),
        };
        let sg = match kind {
            QueryKind::Why => why(g, target, when, budgets.into()),
            QueryKind::Ancestors => ancestors(g, target, when, budgets.into()),
            QueryKind::Descendants => descendants(g, target, when, budgets.into()),
            QueryKind::Impact => impact(g, target, when, budgets.into()),
        };
        complete &= sg.complete;

        match format {
            Format::Text => {
                rendered.push_str(&render_text_subgraph(g, &sg, kind, selector, matched))
            }
            Format::Json => json_results.push(subgraph_json(g, &sg, kind, selector, host)),
            Format::Dot => rendered.push_str(&render_dot_subgraph(g, &sg, kind)),
            Format::Graphml => {
                let index = graphml_graphs.len();
                graphml_graphs.push(graphml_subgraph(
                    g,
                    &sg,
                    kind,
                    selector,
                    host,
                    index,
                    &mut graphml_replaced,
                ))
            }
        }

        if stats {
            // stderr, never the output itself: a duration would make two runs
            // of the same query differ and break every golden test. Nor does a
            // closed stderr cost the answer, as `eprintln!` would have it.
            let _ = writeln!(
                std::io::stderr(),
                "{}: nodes_in_result={} frontier_pops={} edges_examined={} depth={} elapsed={:?}",
                kind.name(),
                sg.stats.nodes_in_result,
                sg.stats.frontier_pops,
                sg.stats.edges_examined,
                sg.stats.depth_reached,
                sg.stats.elapsed
            );
        }
        if !matches!(format, Format::Json | Format::Graphml) {
            rendered.push('\n');
        }
    }
    if format == Format::Json {
        rendered = wrap_json_results(g, json_results);
    }
    if format == Format::Graphml {
        rendered = wrap_graphml_graphs(graphml_graphs, graphml_replaced.total());
    }

    let code = if !complete && fail_on_truncated {
        ExitCode::Incomplete
    } else {
        ExitCode::Ok
    };
    Ok((rendered, code))
}

/// `path` needs an explicit start: it has two endpoints and no natural
/// observation time, and inferring `now()` over a recorded trace would mean
/// nothing.
#[allow(clippy::too_many_arguments)] // signature fixed by the CLI contract: one parameter per flag
pub fn run_path_query(
    snapshot: &FsPath,
    from: &str,
    to: &str,
    host: Option<&str>,
    after: &str,
    format: Format,
    fail_on_truncated: bool,
    verify: bool,
) -> Result<(String, ExitCode), CliError> {
    let g = open(snapshot, verify)?;
    let answer = path_answer(&g, from, to, host, after, format, fail_on_truncated);
    // As in `run_closure_query`: a corrupt read outranks whatever it produced.
    g.check_reads()?;
    answer
}

fn path_answer(
    g: &Graph,
    from: &str,
    to: &str,
    host: Option<&str>,
    after: &str,
    format: Format,
    fail_on_truncated: bool,
) -> Result<(String, ExitCode), CliError> {
    let start_at: Timestamp = parse_time(after)?;

    let from_nodes = resolve(g, &Selector::parse(from)?, host, None)?;
    let to_nodes = resolve(g, &Selector::parse(to)?, host, None)?;

    // A selector may name several entities, and this query answers for ONE
    // pair. Reporting the counts is what keeps that honest: `node:<id>`
    // already narrows, but only a reader who knows the selector was ambiguous
    // will reach for it.
    let q = PathQuery {
        from,
        to,
        host,
        after: start_at,
        from_matches: from_nodes.len(),
        to_matches: to_nodes.len(),
    };

    // Every resolved pair is searched: the first pair with a route need not be
    // the shortest. Ties break on (from node id, to node id), ascending.
    //
    // Completeness aggregates over every pair SEARCHED, not just the winning
    // one: a hidden route in any pair could have been the shortest, or the
    // only one. So one incomplete pair makes the reported answer incomplete
    // even when another pair returned a route.
    let mut best: Option<aetia_query::Path> = None;
    let mut complete = true;
    let mut severed_at: Vec<NodeId> = Vec::new();
    // Each stat is combined by what it measures, not summed blindly:
    // `frontier_pops`, `edges_examined` and `elapsed` are WORK DONE, so they sum
    // over every pair searched; `depth_reached` is an extreme, so it takes the
    // maximum; `nodes_in_result` is the size of the ANSWER, so it comes from the
    // winning route and not from whichever pair happened to be searched last.
    let mut stats = aetia_query::QueryStats::default();
    for a in &from_nodes {
        for b in &to_nodes {
            let ans = path_query(g, *a, *b, start_at);
            complete &= ans.complete;
            severed_at.extend(ans.severed_at);
            stats.frontier_pops += ans.stats.frontier_pops;
            stats.edges_examined += ans.stats.edges_examined;
            stats.elapsed += ans.stats.elapsed;
            stats.depth_reached = stats.depth_reached.max(ans.stats.depth_reached);
            if let Some(p) = ans.route {
                if best.as_ref().is_none_or(|q| p.hops() < q.hops()) {
                    stats.nodes_in_result = ans.stats.nodes_in_result;
                    best = Some(p);
                }
            }
        }
    }
    severed_at.sort_unstable();
    severed_at.dedup();
    let answer = aetia_query::PathAnswer {
        route: best,
        complete,
        severed_at,
        stats,
    };
    // No route is rendered in the REQUESTED format, not as English prose:
    // emitting a sentence under `--format json` left a consumer unable to
    // tell "no route exists" from "the tool broke", both at exit 0.
    let rendered = match format {
        Format::Graphml => render_graphml_path(g, &q, &answer),
        Format::Text => render_text_path(g, &q, &answer),
        Format::Json => render_json_path(g, &q, &answer),
        Format::Dot => render_dot_path(g, &q, &answer),
    };
    let code = if fail_on_truncated && !answer.complete {
        ExitCode::Incomplete
    } else {
        ExitCode::Ok
    };
    Ok((rendered, code))
}
