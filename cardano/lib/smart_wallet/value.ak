use cardano/assets.{Value, quantity_of, reduce, without_lovelace}

pub fn contains_non_ada_assets(required: Value, available: Value) -> Bool {
  required
    |> without_lovelace
    |> reduce(
        True,
        fn(policy_id, asset_name, quantity, valid) {
          valid && quantity_of(available, policy_id, asset_name) >= quantity
        },
      )
}
