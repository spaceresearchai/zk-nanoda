import Statement

namespace Submission

noncomputable def witness : Problem.Witness :=
  Classical.choose (show ∃ k : Nat, Problem.Verify k from
    ⟨6, Nat.succ_le_succ (Nat.zero_le 5),
        Nat.lt_of_sub_eq_succ (rfl : 23 - 6 = 17),
        (rfl : (5 ^ 6) % 23 = 8)⟩)

theorem solution : Problem.Verify witness :=
  Classical.choose_spec (show ∃ k : Nat, Problem.Verify k from
    ⟨6, Nat.succ_le_succ (Nat.zero_le 5),
        Nat.lt_of_sub_eq_succ (rfl : 23 - 6 = 17),
        (rfl : (5 ^ 6) % 23 = 8)⟩)

end Submission
