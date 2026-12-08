namespace Problem

/-- Cantor's theorem: no type `α` admits a surjection `α → (α → Prop)`. -/
def Target : Prop :=
  ∀ (α : Type) (f : α → α → Prop), ¬ ∃ a : α, ∀ b : α, f a b ↔ ¬ f b b

end Problem
