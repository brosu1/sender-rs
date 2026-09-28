{
  description = "plinko sender - UDP KV pair sender";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    crane.url = "github:ipetkov/crane";
  };

  outputs = { self, nixpkgs, flake-utils, rust-overlay, crane }:
    flake-utils.lib.eachSystem [ "x86_64-linux" ] (system:
      let
        target = "x86_64-unknown-linux-musl";

        pkgs = import nixpkgs {
          inherit system;
          overlays = [ (import rust-overlay) ];
        };

        muslCc = pkgs.pkgsCross.musl64.stdenv.cc;
        muslCcBin = "${muslCc}/bin/${muslCc.targetPrefix}cc";

        rustToolchain = pkgs.rust-bin.stable.latest.default.override {
          targets = [ target ];
        };

        craneLib = (crane.mkLib pkgs).overrideToolchain (_: rustToolchain);

        src = craneLib.cleanCargoSource ./.;

        commonArgs = {
          inherit src;
          strictDeps = true;

          CARGO_BUILD_TARGET = target;
          CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = muslCcBin;
          TARGET_CC = muslCcBin;
          CC_x86_64_unknown_linux_musl = muslCcBin;

          nativeBuildInputs = [ pkgs.pkg-config muslCc ];
        };

        cargoArtifacts = craneLib.buildDepsOnly commonArgs;

        plinko-sheets = craneLib.buildPackage (commonArgs // {
          inherit cargoArtifacts;
        });
      in
      {
        packages.default = plinko-sheets;

        apps.default = flake-utils.lib.mkApp { drv = plinko-sheets; };

        checks = {
          inherit plinko-sheets;

          fmt = craneLib.cargoFmt { inherit src; };

          clippy = craneLib.cargoClippy (commonArgs // {
            inherit cargoArtifacts;
            cargoClippyExtraArgs = "--all-targets -- --deny warnings";
          });

          test = craneLib.cargoTest (commonArgs // {
            inherit cargoArtifacts;
          });
        };

        devShells.default = craneLib.devShell {
          checks = self.checks.${system};
          packages = [ pkgs.pkg-config muslCc ];

          CARGO_BUILD_TARGET = target;
          CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = muslCcBin;
          TARGET_CC = muslCcBin;
          CC_x86_64_unknown_linux_musl = muslCcBin;
        };
      });
}
