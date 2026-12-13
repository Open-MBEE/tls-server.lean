import Lake
open Lake DSL

/-
  A package that uses TlsServer links OpenSSL where it builds an executable:

  require TlsServer from git "https://github.com/Open-MBEE/tls-server.lean" @ "<commit>"

  lean_exe myserver where
    moreLinkArgs := #["-lssl", "-lcrypto"]
-/

package TlsServer

@[default_target] lean_lib TlsServer where
  globs := #[.andSubmodules `TlsServer]

/-- Compile-time guards on the public API root `TlsServer.Api`; `lake build` runs them. -/
@[default_target] lean_lib Guards where
  srcDir := "test"
  globs := #[.submodules `Guards]

/-- `lake test`: one connection served over https on the loopback and fetched by the `curl` program. -/
@[test_driver]
lean_exe test where
  srcDir := "test"
  root := `Test
  moreLinkArgs := #["-lssl", "-lcrypto"]

/-- The trace of the shim's headers, so that an edit to one of them rebuilds the objects. -/
def nativeHeadersTrace (pkg : Package) : JobM BuildTrace := do
  let headers : Array System.FilePath := #["leantls_posix.h", "leantls_windows.h", "leantls_openssl.h"]
  headers.foldlM (init := .nil) fun trace header =>
    return trace.mix (← computeTrace (TextFilePath.mk <| pkg.dir / "native" / header))

/-- An object of `native/`. On Windows the compiler is the one Lean's toolchain bundles, with its
flags; elsewhere the system's `cc`. -/
def nativeO (pkg : Package) (name : String) : SpawnM (Job System.FilePath) := do
  let oFile := pkg.buildDir / "native" / s!"{name}.o"
  let srcJob ← inputTextFile <| pkg.dir / "native" / s!"{name}.c"
  let leanInclude := #["-I", (← getLeanIncludeDir).toString]
  if System.Platform.isWindows then
    buildO oFile srcJob (leanInclude ++ (← getLeanInstall).ccFlags) #[] (← getLeanCc) (nativeHeadersTrace pkg)
  else
    buildO oFile srcJob leanInclude #["-fPIC"] (extraDepTrace := nativeHeadersTrace pkg)

/-- The shim over OpenSSL. Its headers come from the system (`libssl-dev`), except on Windows, where
`native/leantls_openssl.h` declares what it uses of the OpenSSL that Lean's toolchain bundles. -/
target leantls.o pkg : System.FilePath := nativeO pkg "leantls"

/-- `lake build declsCheck`, where OpenSSL's headers are installed (not on Windows): the declarations
of `native/leantls_openssl.h` agree with them. -/
target declsCheck pkg : System.FilePath := nativeO pkg "decls_check"

extern_lib libleantls pkg := do
  let name := nameToStaticLib "leantls"
  buildStaticLib (pkg.sharedLibDir / name) #[← leantls.o.fetch]
