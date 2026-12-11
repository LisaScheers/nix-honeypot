{
  pkgs,
  nixpkgs,
  module,
}:
let
  inherit (pkgs) lib;
  evaluate =
    extra:
    (nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        module
        {
          boot.isContainer = true;
          system.stateVersion = "26.05";
        }
        extra
      ];
    }).config;
  disabled = evaluate { };
  enabled = evaluate { services.honeypot.enable = true; };
  custom = evaluate {
    services.honeypot = {
      enable = true;
      openFirewall = true;
      services = {
        ssh = {
          port = 22;
          rejectFirstAttempts = 1;
        };
        http.enable = false;
        ftp.enable = false;
        redis.enable = false;
      };
    };
  };
  duplicate = evaluate {
    services.honeypot = {
      enable = true;
      services.http.port = 2222;
    };
  };
  conflict = evaluate {
    services.honeypot = {
      enable = true;
      services.ssh.port = 22;
    };
    services.openssh.enable = true;
  };
  empty = evaluate {
    services.honeypot = {
      enable = true;
      services = lib.genAttrs [ "ssh" "http" "ftp" "redis" ] (_: {
        enable = false;
      });
    };
  };
  valid = configuration: lib.all (assertion: assertion.assertion) configuration.assertions;
in
assert !(disabled.systemd.services ? honeypot);
assert valid enabled;
assert enabled.networking.firewall.allowedTCPPorts == [ ];
assert enabled.systemd.services.honeypot.serviceConfig.DynamicUser;
assert enabled.systemd.services.honeypot.serviceConfig.CapabilityBoundingSet == [ ];
assert valid custom;
assert custom.networking.firewall.allowedTCPPorts == [ 22 ];
assert
  custom.systemd.services.honeypot.serviceConfig.AmbientCapabilities == [ "CAP_NET_BIND_SERVICE" ];
assert !valid duplicate;
assert !valid conflict;
assert !valid empty;
pkgs.runCommand "honeypot-module-tests" { } ''touch "$out"''
