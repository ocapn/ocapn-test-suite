# Copyright 2023 Jessica Tallon
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import argparse
import sys
from urllib.parse import urlparse

from contrib.syrup import Symbol
from utils.ocapn_uris import OCapNPeer, OCapNSturdyref
from utils.test_suite import CapTPTestRunner
from netlayers.onion import OnionNetlayer
from netlayers.testing_only_tcp import TestingOnlyTCPNetlayer
from netlayers.noise import NoiseNetlayer
from netlayers.relay import RelayNetlayer, UnderlayNetlayer


def setup_netlayer(ocapn_peer, captp_version, crypto_version,
                   relay_account_provider=None):
    """ Setup the netlayer for the provided OCapN peer """
    if ocapn_peer.transport == Symbol("onion"):
        return OnionNetlayer(
            captp_version=captp_version,
            crypto_version=crypto_version
        )
    elif ocapn_peer.transport == Symbol("tcp-testing-only"):
        if ocapn_peer.hints.get("port") is None:
            raise Exception("All tcp-testing-only URIs require a port")
        else:
            return TestingOnlyTCPNetlayer(
                ocapn_peer.hints.get("host"),
                captp_version=captp_version,
                crypto_version=crypto_version
            )
    elif ocapn_peer.transport == Symbol("noise"):
        return NoiseNetlayer(
            setup_netlayer(
                NoiseNetlayer.derive_transport_peer(ocapn_peer),
                captp_version,
                crypto_version
            ),
            captp_version,
            crypto_version
        )
    elif ocapn_peer.transport == Symbol("relay"):
        assert relay_account_provider is not None, "Relay account provider is required"
        return RelayNetlayer(
            setup_netlayer(
                relay_account_provider.peer,
                captp_version=captp_version,
                crypto_version=crypto_version
            ),
            captp_version=captp_version,
            crypto_version=crypto_version,
            account_provider=relay_account_provider
        )
    else:
        raise ValueError(f"Unsupported transport layer: {ocapn_peer.transport}")


if __name__ == "__main__":
    # Support a command line argument which MUST be provided to run the tests
    # this argument should take an address and validate it.
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "locator",
        help="OCapN Peer locator to test against"
    )
    parser.add_argument(
        "--test-module",
        help="Specific test module to run",
        default=None
    )
    parser.add_argument(
        "--captp-version",
        help="Override the CapTP version sent by the test suite",
        default="1.0"
    )
    parser.add_argument(
        "--crypto-version",
        help="Override the crypto version sent by the test susite",
        default="Ed25519_SHA256"
    )
    parser.add_argument(
        "-v",
        "--verbose",
        help="More verbose test printing",
        default=False,
        action="store_true"
    )
    parser.add_argument(
        "--test-delay",
        help="Sets a delay (in seconds) after each test",
        default=0,
        type=int
    )
    parser.add_argument(
        "--relay-account-provider",
        help="URI sturdyref of the relay account provider",
        default=None
    )
    args = parser.parse_args()

    relay_account_provider = None
    if args.relay_account_provider:
        relay_account_provider = OCapNSturdyref.from_uri(
            args.relay_account_provider
        )

    # Parse and validate the address
    ocapn_peer_uri = OCapNPeer.from_uri(args.locator)
    try:
        netlayer = setup_netlayer(
            ocapn_peer_uri,
            args.captp_version,
            args.crypto_version,
            relay_account_provider=relay_account_provider
        )
    except ImportError as e:
        print(f"Unable to setup netlayer: {e}")
        sys.exit(1)

    verbosity = 2 if args.verbose else 1

    runner = CapTPTestRunner(
        netlayer,
        ocapn_peer_uri,
        args.captp_version,
        args.crypto_version,
        args.test_delay,
        verbosity=verbosity
    )
    suite = runner.loadTests(args.test_module)
    result = runner.run(suite)

    if not result.wasSuccessful():
        sys.exit(1)
