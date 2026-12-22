{
  lib,
  pkg-config,
  hiredis,
  openssl,
  rustPlatform,
}:

let
  cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
in
rustPlatform.buildRustPackage {
  pname = cargoToml.package.name;
  version = cargoToml.package.version;

  src = builtins.path {
    path = ./.;
    name = "source";
    filter = path: type: baseNameOf path != ".git" && baseNameOf path != "target";
  };

  cargoLock.lockFile = ./Cargo.lock;

  nativeBuildInputs = [
    pkg-config
    rustPlatform.bindgenHook
  ];
  buildInputs = [
    hiredis
    openssl
  ];

  doCheck = false;

  meta = {
    license = lib.licenses.gpl3Only;
    mainProgram = "opensmtpd-filter-qdgrey";
  };
}
