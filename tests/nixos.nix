{ module }:
{ pkgs, ... }:
{
  name = "honeypot";
  nodes = {
    decoy = { ... }: {
      imports = [ module ];
      services.honeypot = {
        enable = true;
        openFirewall = true;
        services.ssh.port = 22;
      };
    };
    client = { ... }: {
      environment.systemPackages = [ (pkgs.python3.withPackages (ps: [ ps.asyncssh ])) ];
      environment.etc."honeypot-probe.py".source = ./probe.py;
    };
  };
  testScript = ''
    import json
    start_all()
    decoy.wait_for_unit("honeypot.service")
    for port in [22, 8080, 2121, 6379]:
        decoy.wait_for_open_port(port)
    client.succeed("python /etc/honeypot-probe.py")
    decoy.fail("test -e /tmp/attacker-marker")
    decoy.succeed("test $(stat -c %a /var/log/honeypot/events.jsonl) = 600")
    report = json.loads(decoy.succeed("honeypot-report"))
    assert set(report["connections_by_protocol"]) == {"ssh", "http", "ftp", "redis"}
    assert report["events"]["ssh.auth"] >= 1
    assert report["captured_bytes"] > 0
    decoy.succeed("systemctl restart honeypot")
    decoy.wait_for_unit("honeypot.service")
    decoy.succeed("grep -q intrusion /var/log/honeypot/events.jsonl")
  '';
}
