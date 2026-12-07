module

public import TlsServer.Api
public import TlsServer.Protocol

/-! A TLS server over OpenSSL, for tests and mocks served over https — the umbrella: the public API
(`TlsServer.Api`: the calls and the `withConnection` bracket) and the model of the calls with its
theorems (`TlsServer.Protocol`). A package that only calls the server imports `TlsServer.Api`. -/
