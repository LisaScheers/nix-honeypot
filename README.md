# nix-honeypot

A NixOS module providing four low-interaction network decoys. They impersonate
outdated, vulnerable services and retain application payloads for analysis. They
never execute client commands, fetch URLs, expose host files, or forward traffic.

| Decoy | Default TCP port | Simulated behavior |
| --- | ---: | --- |
| SSH | 2222 | OpenSSH 7.2 / Ubuntu 14.04; captures client banners, offered public keys, forwarding/subsystem attempts, and credentials (rejecting obvious canary passwords), with an inert compound/piped fake root shell |
| HTTP | 8080 | Apache 2.4.49 / PHP 5.6 / WordPress 4.7; route-aware responses (`wp-login`, `wp-json`, `xmlrpc`, `robots.txt`, `.env`, `.git/config`, fake CGI/PHPUnit output, and Apache 404 on unknown paths) with structured `Host`/`User-Agent` logging |
| FTP | 2121 | vsFTPd 2.3.4; fake login, RFC control replies (`AUTH`, `OPTS`, `CWD`, `PASV` refusal), no data transfers |
| Redis | 6379 | Unauthenticated Redis 2.8; accepts fake writes, replication/module/Lua/scan commands and `CONFIG GET` queries without modifying anything |

All four are enabled when `services.honeypot.enable = true`. These are deliberately
small emulations, not complete implementations or real vulnerable servers. SSH
records passwords and decrypted shell input, not encrypted transport packets;
HTTP records headers and bodies; FTP records control traffic; Redis records
inline and RESP commands, including binary values. SSH forwarding, SCP, SFTP and
FTP uploads are unavailable. Downloaded malware binaries are not collected.

## Use on a host

Add this flake as an input to your host flake:

```nix
inputs.nix-honeypot = {
  url = "github:LisaScheers/nix-honeypot";
  inputs.nixpkgs.follows = "nixpkgs";
};
```

Import `inputs.nix-honeypot.nixosModules.default` into the host's NixOS modules,
then configure:

```nix
{
  services.honeypot = {
    enable = true;
    openFirewall = true;
    services.ssh.port = 2222;
  };
}
```

The module is also exported as `modules.nixos.honeypot` for dendritic consumers:

```nix
{ inputs, ... }: {
  flake.modules.nixos.decoy-host = {
    imports = [ inputs.nix-honeypot.modules.nixos.honeypot ];
    services.honeypot.enable = true;
    services.honeypot.openFirewall = true;
  };
}
```

The project's own flake uses flake-parts and `import-tree`: each file under
`modules/` is a flake-parts module. The NixOS feature is declared once under
`flake.modules.nixos.honeypot`; the conventional `nixosModules` exports alias it.
There are no host-specific configurations to activate automatically.

To expose decoy SSH on port 22, set `services.honeypot.services.ssh.port = 22`.
Keep administrative SSH on a different port; the module rejects overlap with
`services.openssh.ports`. Other local services also need distinct listening ports.

## Configuration

All options below are under `services.honeypot`:

| Option | Default | Purpose |
| --- | --- | --- |
| `enable` | `false` | Start the decoys |
| `openFirewall` | `false` | Open only enabled decoy TCP ports |
| `listenAddress` | `"0.0.0.0"` | Numeric bind address; use `"::"` for IPv6 or an address on a dedicated interface |
| `services.<ssh\|http\|ftp\|redis>.enable` | `true` | Enable an individual decoy |
| `services.<name>.port` | See above | Listener port |
| `services.ssh.rejectFirstAttempts` | `0` | Initial password attempts to reject per SSH connection before accepting |
| `maxConnections` | `128` | Concurrent connections across all decoys |
| `sessionTimeout` | `120` | Total connection lifetime in seconds |
| `maxPayloadBytes` | `262144` | Captured application bytes per connection |
| `logging.maxFileBytes` | `16777216` | Approximate rotation size, 16 MiB |
| `logging.backups` | `7` | Rotated logs retained alongside the active file |
| `package` | Bundled package | Override the server and report tools |

For example, to run just HTTP and SSH:

```nix
services.honeypot = {
  enable = true;
  services.ftp.enable = false;
  services.redis.enable = false;
};
```

The systemd service uses a dynamic unprivileged user, a read-only host filesystem,
private temporary files and devices, and memory/task limits. A bind capability
is granted only when a configured port is below 1024. The only persistent writes
are the decoy SSH host key under `/var/lib/honeypot` and logs under
`/var/log/honeypot`. The emulations have no outbound connection feature; the
systemd sandbox does not itself impose a network egress firewall.

## Evidence and reports

`/var/log/honeypot/events.jsonl` contains one JSON object per event. Directories
are private and files are created with mode 0600. Payloads can contain passwords
and other sensitive material; access normally requires root.

Events include a UTC timestamp, schema version, protocol, source and destination
addresses/ports and session ID. Payload records carry `payload_base64` (lossless),
`payload_text` (UTF-8 with replacement), and `payload_bytes`. Reassemble Base64
chunks in file order within a session. SSH authentication payloads are JSON objects
with `username` and `password`; `ssh.exec` contains an exec request's command.
Interactive SSH `payload` events contain the received terminal bytes.

Connections are logged even when the client sends nothing. Malformed requests
are captured before parsing. Connections exceeding the payload cap are closed
with a `payload_limit` event; session timeouts and capacity rejections are logged.
Rejected connections have no captured payload. These logs cover accepted TCP
connections, not packets dropped by the firewall or kernel. SSH transport data
received before authentication is not captured as application payload.

Rotation produces `events.jsonl.1` through `events.jsonl.7`, with `.1` the newest.
The default retention budget is approximately 128 MiB; individual JSON records
can exceed a rotation boundary. Old evidence is deleted as files rotate, so copy
logs elsewhere before rotation if you need longer history. Rotation is based on
size, not days, and the local JSONL files are not a tamper-evident archive.

```console
sudo journalctl -u honeypot.service
sudo honeypot-report
sudo honeypot-report --format text
sudo honeypot-report --since 2026-11-13T00:00:00+00:00
sudo honeypot-report /var/log/honeypot/events.jsonl.1 /var/log/honeypot/events.jsonl
```

The report prints JSON (or a terminal summary with `--format text`) with connection counts by protocol, daily counts, unique sources, top 20 source IPs, event counts, protocol errors, probe-category counts, HTTP/SSH/Redis/FTP breakdowns, captured byte totals, time range, capacity rejections and malformed record counts. Explicit `.gz` inputs are supported. It does not print credentials or execute payloads. For concurrent collection, report from a copied snapshot to
avoid races with rotation. For chronological raw analysis, read rotated files
from the highest suffix down to `.1`, then the active file.

## Development and verification

```console
nix develop
python -c 'import asyncssh; print(asyncssh.__version__)'
PYTHONPATH=src python -B -m unittest discover -s tests -v
nix flake check
nix build .#checks.x86_64-linux.nixos
```

Checks cover real SSH authentication and shell sessions, HTTP binary/chunked
bodies, FTP credentials, Redis binary RESP, malformed requests, resource limits,
rotation, reporting and module assertions. The Linux VM test checks firewall
access from another node, privileged SSH binding, systemd sandbox startup,
private log permissions, persistence after restart and inert command handling.
The VM check requires a Linux builder with the `kvm` and `nixos-test` features.

Build the package with `nix build`; its executables are `honeypot --config FILE`
and `honeypot-report`. The module generates the runtime JSON configuration.
