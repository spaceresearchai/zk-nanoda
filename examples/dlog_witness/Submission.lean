import Statement

namespace Submission

def witness : Problem.Witness := 6

theorem solution : Problem.Verify witness :=
  ⟨Nat.succ_le_succ (Nat.zero_le 5),
   Nat.lt_of_sub_eq_succ (rfl : 23 - 6 = 17),
   (rfl : (5 ^ 6) % 23 = 8)⟩

end Submission
