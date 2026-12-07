module

public import TlsServer.Server
public import TlsServer.Bracket

/-!
# TlsServer — the public API root for consumers

`public import TlsServer.Api` is the import for a package that *uses* the server: it brings the calls
and the bracket over one connection, and nothing else.

## What it offers

- **Types**: `TlsServer.Context`, `TlsServer.Listener`, `TlsServer.Connection`, and `TlsServer.TlsIO`,
  the actions that can fail with a message (`open scoped TlsServer` lifts it into `IO`)
  (`TlsServer.Server`).
- **Certificate and context**: `TlsServer.selfSigned`, `TlsServer.serverContext` (`TlsServer.Server`).
- **Listener**: `TlsServer.listen`, `TlsServer.port`, `TlsServer.closeListener` (`TlsServer.Server`).
- **Connection**: `TlsServer.accept`, `TlsServer.read`, `TlsServer.write`, `TlsServer.close`
  (`TlsServer.Server`).
- **Bracket**: `TlsServer.withConnection` and its handle `TlsServer.Open` with `Open.read` and
  `Open.write` (`TlsServer.Bracket`).

## What it leaves out

The umbrella module `TlsServer` imports this module and additionally brings `TlsServer.Protocol`: the
model of the calls (`Cmd`, `St`, `step`, `run`, `Body`) and its theorems. Import the umbrella to state
or use a theorem about a program written on the server; import this module to call the server, and to
document a consumer's API (doc-gen4 over this root generates pages for its import closure only).

Each call is itself the `@[extern]` declaration bound to the native shim: there is no private entry
point under it, so `import all TlsServer.Server` reaches no native call beyond the ones listed above.
`test/Guards/ApiRoot.lean` pins this module's import closure, checks that every name listed above
resolves through this import alone, and pins the `@[extern]` constants to those nine calls;
`test/Guards/ApiRootAll.lean` repeats the last check under `import all`.
-/
