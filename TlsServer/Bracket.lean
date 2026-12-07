module

public import TlsServer.Server

/-! The bracket over one connection: `withConnection` accepts it, hands the body an `Open` handle that can
only be read and written, and closes it when the body ends. `TlsServer.Protocol` is the model of this
bracket and proves that its calls are never refused. -/

namespace TlsServer

/-- A connection within its `withConnection` bracket: it can be read and written, and nothing else; it is
closed when the bracket ends. It is the "local connection name" of RFC 9293 §3.9.1.1, which OPEN returns
and SEND/RECEIVE take, restricted to those two calls and valid while the connection is ESTABLISHED. Only `withConnection` makes one (constructor and connection are private), so
within the bracket no one can close it. A handle kept past its bracket names a closed connection: its
reads and writes then fail with "connection closed". -/
public structure Open where
  /-- The return of a passive OPEN, RFC 9293 §3.9.1.1: "A local connection name will be returned to the
  user by the TCP implementation" — here by `withConnection` alone, which is why the constructor is
  private: no one else can name a connection. -/
  private mk ::
  /-- "the connection defined by the <local socket, remote socket> pair" that the local connection name
  is "a shorthand term for" (RFC 9293 §3.9.1.1); private so that the body can issue nothing on it but
  this structure's SEND and RECEIVE, never a CLOSE. -/
  private conn : Connection

/-- RECEIVE (RFC 9293 §3.9.1.3) through the local connection name: up to `max` bytes of application data
(RFC 8446 §5.1); empty once the peer has closed (`close_notify` received, RFC 8446 §6.1). -/
public def Open.read (o : Open) (max : UInt32 := 65536) : TlsIO ByteArray := TlsServer.read o.conn max

/-- SEND (RFC 9293 §3.9.1.2) through the local connection name: all of `bytes` as application data
(RFC 8446 §5.1). -/
public def Open.write (o : Open) (bytes : ByteArray) : TlsIO Unit := TlsServer.write o.conn bytes

/-- One connection accepted on the listener, `body` run on it, the connection closed when `body` ends —
by return or by error (`close`: the `close_notify` alert of RFC 8446 §6.1 / RFC 5246 §7.2.1, then the
socket). The trace is `withConnectionTrace`, so `withConnection_runs` applies. -/
public def withConnection (ctx : Context) (l : Listener) (body : Open → TlsIO α) : TlsIO α := do
  let c ← accept ctx l
  try body { conn := c } finally close c

end TlsServer
