/// Nearest-rank percentile over an ascending slice. `None` for an empty
/// sample: no measurement is absent, never zero.
///
/// The rank is `ceil(p * len)` in `f64`, so a `p` that is not exactly
/// representable can overshoot an integer rank (`0.07 * 100` is
/// `7.000000000000001`, giving rank 8, not 7). The harness's 0.50, 0.95 and
/// 0.99 are exact for the sample sizes it uses; other callers should know.
pub fn percentile(sorted_micros: &[u64], p: f64) -> Option<u64> {
    if sorted_micros.is_empty() {
        return None;
    }
    let rank = (p * sorted_micros.len() as f64).ceil() as usize;
    let idx = rank.clamp(1, sorted_micros.len()) - 1;
    Some(sorted_micros[idx])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_are_exact_on_a_known_input() {
        let s: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&s, 0.50), Some(50));
        assert_eq!(percentile(&s, 0.95), Some(95));
        assert_eq!(percentile(&s, 0.99), Some(99));
    }

    #[test]
    fn a_single_sample_is_every_percentile() {
        assert_eq!(percentile(&[7], 0.50), Some(7));
        assert_eq!(percentile(&[7], 0.99), Some(7));
    }

    #[test]
    fn an_empty_sample_is_absent_rather_than_zero() {
        assert_eq!(percentile(&[], 0.50), None);
    }

    #[test]
    fn p_one_is_the_maximum_and_two_samples_split_at_the_median() {
        let s: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&s, 1.0), Some(100));
        assert_eq!(percentile(&[10, 20], 0.50), Some(10));
        assert_eq!(percentile(&[10, 20], 0.51), Some(20));
        assert_eq!(percentile(&[10, 20], 1.0), Some(20));
    }
}
