module

public import TlsServer.Api
meta import Lean.Elab.Command
meta import Lean.Compiler.ExternAttr

/-!
# The consumer root `TlsServer.Api` (guard)

This module reaches the library through `public import TlsServer.Api` alone, the way a downstream
package does, and checks the claims that root makes: every name a consumer is told to use resolves
through that one import; its import closure inside the library is the pinned set of modules, with the
model `TlsServer.Protocol` not among them; and none of the shim's `@[extern]` entry points is visible
through it (they are private to `TlsServer.Server`; `import all TlsServer.Server` would still reach them,
which no guard on an ordinary import can rule out).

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

open Lean Elab Command in
run_cmd do
  let env ← getEnv
  let mods := (env.header.moduleNames.filter (`TlsServer).isPrefixOf).map toString
  let got := " ".intercalate mods.qsort.toList
  if got != expectedClosure then
    throwError "the import closure of `TlsServer.Api` moved.\nexpected: {expectedClosure}\ngot: {got}"
  -- Every public constant of the library, whatever its name: none may be `@[extern]` or under `TlsServer.Extern`.
  let visible := env.constants.fold (init := #[]) fun acc n _ =>
    let fromLibrary := (env.getModuleIdxFor? n).any fun i => (`TlsServer).isPrefixOf env.header.moduleNames[i.toNat]!
    if fromLibrary && !isPrivateName n && (isExtern env n || (`TlsServer.Extern).isPrefixOf n) then acc.push n else acc
  unless visible.isEmpty do
    throwError "entry points of the shim are visible through `TlsServer.Api`: {visible.qsort (·.toString < ·.toString)}"

end Guards.ApiRoot
