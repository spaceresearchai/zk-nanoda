namespace Problem

abbrev Witness : Type := Nat

/-- Constructive discrete logarithm witness target:
    Find `k` with `1 ≤ k < 23` such that `5^k ≡ 8 (mod 23)`. -/
def Verify (k : Witness) : Prop :=
  1 ≤ k ∧ k < 23 ∧ (5 ^ k) % 23 = 8

end Problem
