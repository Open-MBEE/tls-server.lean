module

import all TlsServer.Server
import all TlsServer.Bracket
public import TlsServer.Api
meta import Guards.ApiRoot
meta import Lean.Elab.Command
meta import Lean.Compiler.ExternAttr

/-!
# Nothing native under `TlsServer.Api` (guard)

`import all` opens the private scope of a module. This module asks for it on every module of the API
root and checks that the `@[extern]` constants it then sees, private ones included, are still the nine
documented calls: `import all` reaches no native entry point that `import TlsServer.Api` does not.
-/

open Lean Elab Command in
run_cmd do
  let env ← getEnv
  let externs := env.constants.fold (init := #[]) fun acc n _ =>
    let fromLibrary := (env.getModuleIdxFor? n).any fun i => (`TlsServer).isPrefixOf env.header.moduleNames[i.toNat]!
    if fromLibrary && isExtern env n then acc.push (privateToUserName n).toString else acc
  let got := " ".intercalate externs.qsort.toList
  if got != Guards.ApiRoot.expectedExterns then
    throwError "`import all` reaches native calls outside `TlsServer.Api`.\nexpected: {Guards.ApiRoot.expectedExterns}\ngot: {got}"
