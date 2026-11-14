{ lib, python3Packages }:
python3Packages.buildPythonApplication {
  pname = "nix-honeypot";
  version = "0.1.0";
  pyproject = true;
  src = ../../src;
  build-system = [ python3Packages.setuptools ];
  dependencies = [ python3Packages.asyncssh ];
  pythonImportsCheck = [ "honeypot" ];
  meta = {
    description = "Inert network decoys with bounded JSON payload capture";
    license = lib.licenses.mit;
    mainProgram = "honeypot";
    platforms = lib.platforms.unix;
  };
}
