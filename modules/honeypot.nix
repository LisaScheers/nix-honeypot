{
  flake.modules.nixos.honeypot =
    {
      config,
      lib,
      pkgs,
      ...
    }:
    let
      cfg = config.services.honeypot;
      inherit (lib)
        mkEnableOption
        mkIf
        mkOption
        types
        ;
      defaults = {
        ssh = 2222;
        http = 8080;
        ftp = 2121;
        redis = 6379;
      };
      enabled = lib.filterAttrs (_: service: service.enable) cfg.services;
      ports = map (service: service.port) (builtins.attrValues enabled);
      settings = pkgs.writeText "honeypot.json" (
        builtins.toJSON {
          inherit (cfg)
            listenAddress
            maxConnections
            sessionTimeout
            maxPayloadBytes
            ;
          services = lib.mapAttrs (
            name: service:
            {
              inherit (service) port;
            }
            // lib.optionalAttrs (name == "ssh" && service.rejectFirstAttempts > 0) {
              inherit (service) rejectFirstAttempts;
            }
          ) enabled;
          stateDirectory = "/var/lib/honeypot";
          logDirectory = "/var/log/honeypot";
          inherit (cfg.logging) maxFileBytes backups;
        }
      );
    in
    {
      options.services.honeypot = {
        enable = mkEnableOption "isolated SSH, HTTP, FTP and Redis decoys";
        package = mkOption {
          type = types.package;
          default = pkgs.callPackage ../pkgs/honeypot { };
          defaultText = lib.literalExpression "pkgs.callPackage ../pkgs/honeypot { }";
          description = "Package providing honeypot and honeypot-report.";
        };
        listenAddress = mkOption {
          type = types.str;
          default = "0.0.0.0";
          description = "Numeric IPv4 or IPv6 address shared by the decoy listeners.";
        };
        openFirewall = mkOption {
          type = types.bool;
          default = false;
          description = "Open enabled decoy TCP ports in the NixOS firewall.";
        };
        services = lib.mapAttrs (
          name: port:
          {
            enable = mkOption {
              type = types.bool;
              default = true;
              description = "Enable the ${name} decoy when the honeypot is enabled.";
            };
            port = mkOption {
              type = types.port;
              default = port;
              description = "TCP port for the ${name} decoy.";
            };
          }
          // lib.optionalAttrs (name == "ssh") {
            rejectFirstAttempts = mkOption {
              type = types.ints.between 0 10;
              default = 0;
              description = "Reject this many initial password attempts per SSH connection before accepting.";
            };
          }
        ) defaults;
        maxConnections = mkOption {
          type = types.ints.between 1 1024;
          default = 128;
          description = "Maximum concurrent sessions across all protocols.";
        };
        sessionTimeout = mkOption {
          type = types.ints.between 1 3600;
          default = 120;
          description = "Maximum total lifetime of a connection, in seconds.";
        };
        maxPayloadBytes = mkOption {
          type = types.ints.between 1024 (16 * 1024 * 1024);
          default = 256 * 1024;
          description = "Maximum captured application payload bytes per connection.";
        };
        logging = {
          maxFileBytes = mkOption {
            type = types.ints.between (1024 * 1024) (1024 * 1024 * 1024);
            default = 16 * 1024 * 1024;
            description = "Rotate the JSONL log at this size (approximately).";
          };
          backups = mkOption {
            type = types.ints.between 1 100;
            default = 7;
            description = "Number of rotated log files to retain in addition to the active file.";
          };
        };
      };

      config = mkIf cfg.enable {
        assertions = [
          {
            assertion = ports != [ ];
            message = "services.honeypot needs at least one enabled decoy.";
          }
          {
            assertion = builtins.length ports == builtins.length (lib.unique ports);
            message = "services.honeypot decoys must use distinct ports.";
          }
          {
            assertion =
              !config.services.openssh.enable || lib.intersectLists ports config.services.openssh.ports == [ ];
            message = "services.honeypot must not share a port with the host's real OpenSSH service.";
          }
        ];
        networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall ports;
        environment.systemPackages = [ cfg.package ];
        systemd.services.honeypot = {
          description = "Payload-capturing decoy services";
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          serviceConfig = {
            ExecStart = "${lib.getExe cfg.package} --config ${settings}";
            DynamicUser = true;
            StateDirectory = "honeypot";
            StateDirectoryMode = "0700";
            LogsDirectory = "honeypot";
            LogsDirectoryMode = "0700";
            WorkingDirectory = "/var/lib/honeypot";
            UMask = "0077";
            Restart = "on-failure";
            RestartSec = 5;
            NoNewPrivileges = true;
            PrivateTmp = true;
            PrivateDevices = true;
            ProtectSystem = "strict";
            ProtectHome = true;
            ProtectKernelTunables = true;
            ProtectKernelModules = true;
            ProtectKernelLogs = true;
            ProtectControlGroups = true;
            ProtectClock = true;
            RestrictSUIDSGID = true;
            RestrictRealtime = true;
            LockPersonality = true;
            MemoryDenyWriteExecute = true;
            RestrictAddressFamilies = [
              "AF_INET"
              "AF_INET6"
              "AF_UNIX"
            ];
            CapabilityBoundingSet = lib.optional (lib.any (port: port < 1024) ports) "CAP_NET_BIND_SERVICE";
            AmbientCapabilities = lib.optional (lib.any (port: port < 1024) ports) "CAP_NET_BIND_SERVICE";
            MemoryMax = "256M";
            TasksMax = 64;
            LimitNOFILE = 1024;
          };
        };
      };
    };
}
