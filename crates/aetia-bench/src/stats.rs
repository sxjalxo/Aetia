/// Nearest-rank percentile over an ascending slice. Zero for an empty sample,
/// which a caller reports as absent rather than as a measurement of zero.
pub fn percentile(sorted_micros: &[u64], p: f64) -> u64 {
    if sorted_micros.is_empty() {
        return 0;
    }
    let rank = (p * sorted_micros.len() as f64).ceil() as usize;
    let idx = rank.clamp(1, sorted_micros.len()) - 1;
    sorted_micros[idx]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_are_exact_on_a_known_input() {
        let s: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&s, 0.50), 50);
        assert_eq!(percentile(&s, 0.95), 95);
        assert_eq!(percentile(&s, 0.99), 99);
    }

    #[test]
    fn a_single_sample_is_every_percentile() {
        assert_eq!(percentile(&[7], 0.50), 7);
        assert_eq!(percentile(&[7], 0.99), 7);
    }

    #[test]
    fn an_empty_sample_is_zero_rather_than_a_panic() {
        assert_eq!(percentile(&[], 0.50), 0);
    }
}
