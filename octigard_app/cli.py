#!/usr/bin/env python3
"""
OCTIGARD APPLICATION -- COMMAND LINE ENTRY POINT
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

    octigard [--port N] [--host H] [--install-file PATH]
    octigard --provision     create the install secrets and show the
                             access token once, then exit
    octigard --show-token    print the dashboard access token from the
                             install file, then exit

First launch provisions the installation: fresh guard keys and a
dashboard access token are generated from OS randomness and stored in
the install file (0600). When that happens, the token and the full
dashboard URL are printed once -- that printout is the one planned
disclosure of the token. Later launches print the dashboard URL and a
reminder; the token itself is shown again only by --show-token.

The dashboard binds to 127.0.0.1 by default. Binding to any other
address is the operator's explicit decision (--host), and exposing
the dashboard to a network is out of scope for V1 (see INSTALL.md).
The software makes no outbound network calls.
"""

import argparse
import sys

from octigard_app.persistence import StateStore
from octigard_app.provisioning import default_install_path, load_or_create
from octigard_app.server import OctigardApp, serve

DEFAULT_PORT = 8770


def _announce(secrets, host, port):
    url = f"http://{host}:{port}/"
    if secrets.created_now:
        print("OCTIGARD installation provisioned.")
        print(f"  install file : {secrets.path} (permissions 0600)")
        print(f"  access token : {secrets.access_token}")
        print(f"  dashboard    : {url}?token={secrets.access_token}")
        print("The access token is shown this once. Store it; "
              "`octigard --show-token` prints it again from the "
              "install file.")
    else:
        print(f"OCTIGARD install file: {secrets.path}")
        print(f"Dashboard: {url}  (control endpoints need the access "
              f"token; `octigard --show-token` prints it)")


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="octigard",
        description="OCTIGARD V1 -- guarded-fabric chip model, device "
                    "layer and dashboard. AVERIIC SYSTEMS.")
    parser.add_argument("port", nargs="?", type=int, default=DEFAULT_PORT,
                        help="dashboard port (default 8770)")
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind address (default 127.0.0.1; any other "
                             "value exposes the dashboard to a network and "
                             "is the operator's decision)")
    parser.add_argument("--install-file", default=None,
                        help="path to the install secrets file "
                             "(default: $OCTIGARD_HOME/install.json or "
                             "~/.octigard/install.json)")
    parser.add_argument("--provision", action="store_true",
                        help="create the install secrets if needed, show "
                             "the access token once, and exit")
    parser.add_argument("--show-token", action="store_true",
                        help="print the dashboard access token and exit")
    args = parser.parse_args(argv)

    path = args.install_file or default_install_path()
    secrets = load_or_create(path)

    if args.show_token:
        print(secrets.access_token)
        return 0
    if args.provision:
        _announce(secrets, args.host, args.port)
        return 0

    _announce(secrets, args.host, args.port)
    app = OctigardApp(secrets, state_store=StateStore(path))
    serve(app, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
