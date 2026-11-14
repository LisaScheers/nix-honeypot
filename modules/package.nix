{ config, ... }:
{
  systems = [
    "x86_64-linux"
    "aarch64-linux"
    "x86_64-darwin"
    "aarch64-darwin"
  ];

  flake.nixosModules = {
    honeypot = config.flake.modules.nixos.honeypot;
    default = config.flake.modules.nixos.honeypot;
  };

  perSystem = { pkgs, ... }: {
    packages = rec {
      honeypot = pkgs.callPackage ../pkgs/honeypot { };
      default = honeypot;
    };
    formatter = pkgs.nixfmt;
    devShells.default = pkgs.mkShell {
      packages = [
        (pkgs.python3.withPackages (ps: [ ps.asyncssh ]))
        pkgs.nixfmt
        pkgs.ruff
      ];
    };
  };
}
