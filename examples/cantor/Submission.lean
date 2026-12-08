import Statement

namespace Submission

theorem solution : Problem.Target := by
  intro α f ⟨a, ha⟩
  have h := ha a
  exact (fun hfa => (h.mp hfa) hfa) (h.mpr (fun hfa => (h.mp hfa) hfa))

end Submission
