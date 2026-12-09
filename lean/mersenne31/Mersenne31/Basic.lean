/-
  Mersenne31 finite field arithmetic (p = 2^31 - 1), formalized in Lean 4 core.

  Defines exact addition, subtraction and multiplication on field elements
  (natural numbers in [0, p)), proves closure, commutativity, associativity
  and distributivity, and proves the fast bit-shift reduction
  `(x & p) + (x >> 31)` equals `x % p` for x < 2^62 (which covers every
  product of two field elements). Only the standard axioms
  {propext, Classical.choice, Quot.sound} are used; no sorry, no Mathlib.
-/

namespace Mersenne31

/-- The Mersenne prime p = 2^31 - 1. -/
def p : Nat := 2 ^ 31 - 1

theorem p_eq : p = 2147483647 := rfl

theorem p_pos : 0 < p := by decide

/-- 2^31 is one more than p (the fact the fast reduction relies on). -/
theorem two_pow_31_eq : 2 ^ 31 = p + 1 := by decide

/-- Low 31 bits of x. -/
theorem land_p (x : Nat) : (x &&& p) = x % 2 ^ 31 := by
  unfold p
  exact Nat.and_pow_two_sub_one_eq_mod x 31

/-- High bits of x: x divided by 2^31. -/
theorem shr_31 (x : Nat) : (x >>> 31) = x / 2 ^ 31 :=
  Nat.shiftRight_eq_div_pow x 31

/-- Fast reduction to [0, p) for x < 2^62, via the bit-shift trick
    `(x & p) + (x >> 31)`, applied twice with a final conditional subtract. -/
def fastReduce (x : Nat) : Nat :=
  let s := (x &&& p) + (x >>> 31)
  let s2 := (s &&& p) + (s >>> 31)
  if s2 < p then s2 else s2 - p

/-- The low-plus-high split is congruent to x modulo p. -/
theorem split_mod_p (x : Nat) : ((x % 2 ^ 31) + (x / 2 ^ 31)) % p = x % p := by
  rw [p_eq]
  omega

/-- Conditional subtract equals the remainder, for y < p + 2. -/
theorem cond_sub_eq_mod (y : Nat) (hy : y < p + 2) :
    (if y < p then y else y - p) = y % p := by
  by_cases h : y < p
  · rw [if_pos h, Nat.mod_eq_of_lt h]
  · rw [if_neg h]
    have hge : p ≤ y := Nat.le_of_not_lt h
    rw [p_eq] at hy hge ⊢
    omega

/-- Fast reduction equals `x % p` for x < 2^62. -/
theorem fastReduce_eq_mod (x : Nat) (hx : x < 2 ^ 62) : fastReduce x = x % p := by
  have hsplit : ((x % 2 ^ 31) + (x / 2 ^ 31)) % p = x % p := split_mod_p x
  have hs_eq : (x &&& p) + (x >>> 31) = (x % 2 ^ 31) + (x / 2 ^ 31) := by
    rw [land_p, shr_31]
  have hs2_mod : ((((x % 2 ^ 31) + (x / 2 ^ 31)) % 2 ^ 31)
      + (((x % 2 ^ 31) + (x / 2 ^ 31)) / 2 ^ 31)) % p
      = ((x % 2 ^ 31) + (x / 2 ^ 31)) % p :=
    split_mod_p ((x % 2 ^ 31) + (x / 2 ^ 31))
  have hs2_lt : (((x % 2 ^ 31) + (x / 2 ^ 31)) % 2 ^ 31)
      + (((x % 2 ^ 31) + (x / 2 ^ 31)) / 2 ^ 31) < p + 2 := by
    have h1 : ((x % 2 ^ 31) + (x / 2 ^ 31)) % 2 ^ 31 < 2 ^ 31 :=
      Nat.mod_lt _ (by decide)
    have h2 : ((x % 2 ^ 31) + (x / 2 ^ 31)) / 2 ^ 31 ≤ 1 := by omega
    have hp : p = 2147483647 := p_eq
    omega
  unfold fastReduce
  dsimp only
  rw [hs_eq]
  have hs2_eq : (((x % 2 ^ 31) + (x / 2 ^ 31)) &&& p)
      + (((x % 2 ^ 31) + (x / 2 ^ 31)) >>> 31)
      = (((x % 2 ^ 31) + (x / 2 ^ 31)) % 2 ^ 31)
        + (((x % 2 ^ 31) + (x / 2 ^ 31)) / 2 ^ 31) := by
    rw [land_p, shr_31]
  rw [hs2_eq, cond_sub_eq_mod _ hs2_lt, hs2_mod, hsplit]

/-- Field addition: (a + b) % p. -/
def add (a b : Nat) : Nat := (a + b) % p

/-- Field multiplication via the fast reduction (equals (a * b) % p). -/
def mul (a b : Nat) : Nat := fastReduce (a * b)

/-- Field subtraction: (a + p - b) % p (valid for a, b < p). -/
def sub (a b : Nat) : Nat := (a + p - b) % p

/-- Multiplication through the fast path equals the specification. -/
theorem mul_eq_mod (a b : Nat) (ha : a < p) (hb : b < p) :
    mul a b = (a * b) % p := by
  unfold mul
  apply fastReduce_eq_mod
  have hp : p = 2147483647 := p_eq
  have ha31 : a < 2 ^ 31 := by omega
  have hb31 : b < 2 ^ 31 := by omega
  calc a * b < 2 ^ 31 * 2 ^ 31 :=
        Nat.mul_lt_mul_of_lt_of_le ha31 (Nat.le_of_lt hb31) (by decide)
    _ = 2 ^ 62 := by decide

theorem add_lt_p (a b : Nat) : add a b < p :=
  Nat.mod_lt _ p_pos

theorem mul_lt_p (a b : Nat) (ha : a < p) (hb : b < p) : mul a b < p := by
  rw [mul_eq_mod a b ha hb]
  exact Nat.mod_lt _ p_pos

theorem sub_lt_p (a b : Nat) : sub a b < p :=
  Nat.mod_lt _ p_pos

theorem add_comm (a b : Nat) : add a b = add b a := by
  unfold add
  rw [Nat.add_comm]

theorem mul_comm (a b : Nat) (ha : a < p) (hb : b < p) : mul a b = mul b a := by
  rw [mul_eq_mod a b ha hb, mul_eq_mod b a hb ha, Nat.mul_comm]

/-- Helpers that strip a single inner `%` before an outer `%`. -/
theorem add_mod_left' (a b n : Nat) : (a % n + b) % n = (a + b) % n := by
  rw [Nat.add_mod, Nat.mod_mod, ← Nat.add_mod]

theorem add_mod_right' (a b n : Nat) : (a + b % n) % n = (a + b) % n := by
  rw [Nat.add_mod, Nat.mod_mod, ← Nat.add_mod]

theorem mul_mod_left' (a b n : Nat) : (a % n * b) % n = (a * b) % n := by
  rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]

theorem mul_mod_right2' (a b n : Nat) : (a * (b % n)) % n = (a * b) % n := by
  rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]

theorem add_assoc (a b c : Nat) : add (add a b) c = add a (add b c) := by
  unfold add
  calc ((a + b) % p + c) % p = (a + b + c) % p := add_mod_left' _ _ _
    _ = (a + (b + c)) % p := by rw [Nat.add_assoc]
    _ = (a + (b + c) % p) % p := (add_mod_right' _ _ _).symm

theorem mul_assoc (a b c : Nat) (ha : a < p) (hb : b < p) (hc : c < p) :
    mul (mul a b) c = mul a (mul b c) := by
  rw [mul_eq_mod (mul a b) c (mul_lt_p a b ha hb) hc,
    mul_eq_mod a (mul b c) ha (mul_lt_p b c hb hc),
    mul_eq_mod a b ha hb, mul_eq_mod b c hb hc]
  calc ((a * b) % p * c) % p = (a * b * c) % p := mul_mod_left' _ _ _
    _ = (a * (b * c)) % p := by rw [Nat.mul_assoc]
    _ = (a * ((b * c) % p)) % p := (mul_mod_right2' _ _ _).symm

theorem left_distrib (a b c : Nat) (ha : a < p) (hb : b < p) (hc : c < p) :
    mul a (add b c) = add (mul a b) (mul a c) := by
  rw [mul_eq_mod a (add b c) ha (add_lt_p b c),
    mul_eq_mod a b ha hb, mul_eq_mod a c ha hc]
  unfold add
  calc (a * ((b + c) % p)) % p = (a * (b + c)) % p := mul_mod_right2' _ _ _
    _ = (a * b + a * c) % p := by rw [Nat.mul_add]
    _ = ((a * b) % p + (a * c) % p) % p := Nat.add_mod _ _ _

theorem right_distrib (a b c : Nat) (ha : a < p) (hb : b < p) (hc : c < p) :
    mul (add a b) c = add (mul a c) (mul b c) := by
  rw [mul_eq_mod (add a b) c (add_lt_p a b) hc,
    mul_eq_mod a c ha hc, mul_eq_mod b c hb hc]
  unfold add
  calc (((a + b) % p) * c) % p = ((a + b) * c) % p := mul_mod_left' _ _ _
    _ = (a * c + b * c) % p := by rw [Nat.add_mul]
    _ = ((a * c) % p + (b * c) % p) % p := Nat.add_mod _ _ _

end Mersenne31
