import Mersenne31

open Mersenne31

/-- Deterministic Lean -> Rust JSON test vectors for the Mersenne31 field.
    Mirrors the monetary-invariants `export-vectors` pattern: the values are
    computed by the verified field operations in `Mersenne31.Basic`, so the
    JSON here is the reference the Rust side diffs against. -/
def main : IO Unit := do
  -- Fixed vectors (all inputs < p).
  let a := 123456789
  let b := 987654321
  let c := 2147483646 -- p - 1
  let d := 2
  IO.println "{"
  IO.println "  \"prime\": 2147483647,"
  IO.println "  \"vectors\": ["
  IO.println ("    {\"op\": \"add\", \"a\": " ++ toString a ++ ", \"b\": " ++ toString b ++ ", \"out\": " ++ toString (add a b) ++ "},")
  IO.println ("    {\"op\": \"add\", \"a\": " ++ toString c ++ ", \"b\": " ++ toString d ++ ", \"out\": " ++ toString (add c d) ++ "},")
  IO.println ("    {\"op\": \"mul\", \"a\": " ++ toString a ++ ", \"b\": " ++ toString b ++ ", \"out\": " ++ toString (mul a b) ++ "},")
  IO.println ("    {\"op\": \"mul\", \"a\": " ++ toString c ++ ", \"b\": " ++ toString c ++ ", \"out\": " ++ toString (mul c c) ++ "},")
  IO.println ("    {\"op\": \"sub\", \"a\": " ++ toString a ++ ", \"b\": " ++ toString b ++ ", \"out\": " ++ toString (sub a b) ++ "},")
  IO.println ("    {\"op\": \"sub\", \"a\": " ++ toString b ++ ", \"b\": " ++ toString a ++ ", \"out\": " ++ toString (sub b a) ++ "},")
  IO.println ("    {\"op\": \"fastReduce\", \"x\": 4611686014132420609, \"out\": " ++ toString (fastReduce 4611686014132420609) ++ "}")
  IO.println "  ]"
  IO.println "}"
  pure ()
