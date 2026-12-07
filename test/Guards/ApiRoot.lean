module

public import TlsServer.Api
meta import Lean.Elab.Command
meta import Lean.Compiler.ExternAttr

/-!
# The consumer root `TlsServer.Api` (guard)

This module reaches the library through `public import TlsServer.Api` alone, the way a downstream
package does, and checks the claims that root makes: every name a consumer is told to use resolves
through that one import; its import closure inside the library is the pinned set of modules, with the
model `TlsServer.Protocol` not among them; and the `@[extern]` constants of the library are exactly the nine documented calls, so there is no
native entry point under the API for any import to reach (`Guards.ApiRootAll` repeats that check under
`import all`).

The closure is read off this module's own environment header, so it is the set of modules Lean loaded,
not a count of `import` lines.
-/

namespace Guards.ApiRoot

open TlsServer
open scoped TlsServer

/-! ## 1. The names resolve -/

def certificate (certPath keyPath : String) : TlsIO Unit :=
  selfSigned "localhost" "IP:127.0.0.1,DNS:localhost" 1 certPath keyPath
def context (certPath keyPath : String) : TlsIO Context := serverContext certPath keyPath
def listener : TlsIO Listener := listen "127.0.0.1" 0
def boundPort (l : Listener) : UInt16 := port l
def listenerClosed (l : Listener) : TlsIO Unit := closeListener l
def connection (ctx : Context) (l : Listener) : TlsIO Connection := accept ctx l
def received (c : Connection) : TlsIO ByteArray := read c
def sent (c : Connection) (bytes : ByteArray) : TlsIO Unit := write c bytes
def closed (c : Connection) : TlsIO Unit := close c
def echoed (ctx : Context) (l : Listener) : TlsIO Unit :=
  withConnection ctx l fun (o : Open) => do o.write (← o.read)
def lifted (l : Listener) : IO Unit := closeListener l

/-! ## 2. The closure is slim -/

/-- The `TlsServer` modules a consumer of `TlsServer.Api` loads, the root included. -/
def expectedClosure : String := "TlsServer.Api TlsServer.Bracket TlsServer.Server"

/-- The `@[extern]` constants of the library: the documented calls themselves, with no layer under them. -/
public def expectedExterns : String :=
  "TlsServer.accept TlsServer.close TlsServer.closeListener TlsServer.listen TlsServer.port TlsServer.read " ++
  "TlsServer.selfSigned TlsServer.serverContext TlsServer.write"

open Lean Elab Command in
run_cmd do
  let env ← getEnv
  let mods := (env.header.moduleNames.filter (`TlsServer).isPrefixOf).map toString
  let got := " ".intercalate mods.qsort.toList
  if got != expectedClosure then
    throwError "the import closure of `TlsServer.Api` moved.\nexpected: {expectedClosure}\ngot: {got}"
  -- The `@[extern]` constants of the library are the nine documented calls, each public under its own name.
  let externs := env.constants.fold (init := #[]) fun acc n _ =>
    let fromLibrary := (env.getModuleIdxFor? n).any fun i => (`TlsServer).isPrefixOf env.header.moduleNames[i.toNat]!
    if fromLibrary && isExtern env n then acc.push (privateToUserName n).toString else acc
  let got := " ".intercalate externs.qsort.toList
  if got != expectedExterns then
    throwError "the native calls behind `TlsServer.Api` moved.\nexpected: {expectedExterns}\ngot: {got}"

end Guards.ApiRoot
