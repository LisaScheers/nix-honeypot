{ inputs, config, ... }:
{
  perSystem = { pkgs, self', ... }: {
    checks = {
      package = self'.packages.honeypot;
      protocols =
        pkgs.runCommand "honeypot-protocol-tests"
          {
            nativeBuildInputs = [ (pkgs.python3.withPackages (ps: [ ps.asyncssh ])) ];
          }
          ''
            export PYTHONPATH=${../src}
            python -B -m unittest discover -s ${../tests} -p 'test_*.py' -v
            touch "$out"
          '';
      module = import ../tests/module.nix {
        inherit pkgs;
        inherit (inputs) nixpkgs;
        module = config.flake.modules.nixos.honeypot;
      };
      lint =
        pkgs.runCommand "honeypot-lint"
          {
            nativeBuildInputs = [
              pkgs.ruff
              pkgs.nixfmt
            ];
          }
          ''
            ruff check --config ${../ruff.toml} ${../src} ${../tests}
            ruff format --check --config ${../ruff.toml} ${../src} ${../tests}
            nixfmt --check ${../flake.nix} ${../modules}/*.nix ${../pkgs/honeypot/default.nix} ${../tests}/*.nix ${../examples}/*.nix
            touch "$out"
          '';
    }
    // pkgs.lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") {
      nixos = pkgs.testers.runNixOSTest (
        import ../tests/nixos.nix {
          module = config.flake.modules.nixos.honeypot;
        }
      );
    };
  };
}
