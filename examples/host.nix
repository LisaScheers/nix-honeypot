{ inputs, ... }:
{
  imports = [ inputs.nix-honeypot.nixosModules.default ];
  services.honeypot = {
    enable = true;
    openFirewall = true;
    # Keep real administration SSH on its own port.
    # The module refuses to overlap with services.openssh.ports.
    services.ssh.port = 2222;
  };
}
