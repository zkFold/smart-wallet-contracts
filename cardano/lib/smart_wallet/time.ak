use aiken/interval.{Finite, Interval, NegativeInfinity, PositiveInfinity}

pub fn upper_before_exp(validity_range: Interval, exp_seconds: Int) -> Bool {
  when validity_range.upper_bound.bound_type is {
    Finite(upper_bound) -> upper_bound < exp_seconds * 1_000
    _ -> False
  }
}

pub fn starts_at_or_after(validity_range: Interval, time: Int) -> Bool {
  when validity_range.lower_bound.bound_type is {
    Finite(lower_bound) -> lower_bound >= time
    PositiveInfinity -> True
    NegativeInfinity -> False
  }
}
