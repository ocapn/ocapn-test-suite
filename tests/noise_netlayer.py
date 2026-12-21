# Copyright 2026 Jessica Tallon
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

import unittest

import utils.base64 as base64
from netlayers.noise import NoiseNetlayer
from utils.test_suite import CapTPTestCase
from utils.captp_types import *
from utils.test_suite import retry_on_network_timeout
from contrib import syrup

from noise.connection import NoiseConnection, Keypair

class NoiseNetlayerTest(CapTPTestCase):
    """ Tests the noise netlayer """

    INCORRECT_NOISE_PROTOCOL = b"Noise_XX_25519_AESGCM_SHA256"

    def __init__(self, netlayer, ocapn_peer, *args, **kwargs):
        # If the test suite is configured with the relay or noise netlayer
        # then grab the transport netlayer as that's what we need to run
        # these tests.
        if isinstance(netlayer, NoiseNetlayer):
            self.noise_netlayer = netlayer
            self.noise_peer = ocapn_peer
            netlayer = netlayer.transport_netlayer
            connector = OCapNSturdyref.from_uri(
                ocapn_peer.hints.get("connector")
            )
            self.remote_connector_swissnum = connector.swiss_num
            ocapn_peer = connector.peer
            self.supports_noise = True
        else:
            self.supports_noise = False
        return super().__init__(netlayer, ocapn_peer, *args, **kwargs)

    @retry_on_network_timeout
    def setUp(self):
        if not self.supports_noise:
            raise unittest.SkipTest("Does not support noise")
        return super().setUp()

    def exchange_outboxes(self):
        """ Messages noise connector with our outbox and get theirs """
        noise_connector_vow = self.remote.fetch_object(
            self.remote_connector_swissnum,
            pipeline=True
        )
        our_outbox = self.remote.next_import_object
        remote_outbox = self.remote.next_answer
        deliver_outbox = OpDeliver(
            to=noise_connector_vow,
            args=[our_outbox],
            answer_position=remote_outbox.position,
            resolve_me_desc=self.remote.next_import_object,
            listen_mode=ListenMode.SHORTENING_ONLY
        )
        self.remote.send_message(deliver_outbox)
        return our_outbox, remote_outbox

    def write_noise_handshake_message(self, noise, outbox):
        """ Writes a noise handshake message """
        noise_message = noise.write_message()
        captp_message = OpDeliverOnly(
            outbox,
            [syrup.Symbol("deliver"), noise_message]
        )
        self.remote.send_message(captp_message)

    def read_noise_handshake_message(self, noise, inbox, timeout=10):
        """ Reads their noise handshake message """
        message = self.remote.expect_message_to(
            inbox.to_desc_export(),
            timeout=timeout
        )
        if message.args[0] == syrup.Symbol("abort"):
            return message
        elif message.args[0] == syrup.Symbol("deliver"):
            noise.read_message(message.args[1])
        else:
            raise Exception("Unknown message to inbox", message)

    @property
    def remote_static_key(self):
        return base64.b32decode(
            self.noise_peer.designator.upper(),
            padded=False
        )

    def test_sending_incorrect_noise_pattern(self):
        """ Session does not accept a different noise pattern """
        # Shouldn't happen, but double check our invalid pattern is invalid
        assert self.INCORRECT_NOISE_PROTOCOL != NoiseNetlayer.PROTOCOL_NAME

        # Setup session and exchange outboxes
        self.remote.setup_session(self.captp_version, self.crypto_version)
        inbox, outbox = self.exchange_outboxes()

        # Setup noise! (don't need to extract the key as it's XX)
        noise = NoiseConnection.from_name(self.INCORRECT_NOISE_PROTOCOL)
        noise.set_as_initiator()
        noise.set_keypair_from_private_bytes(
            Keypair.STATIC,
            self.noise_netlayer.static_private_bytes
        )
        noise.start_handshake()
        abort_message = None
        while not noise.handshake_finished:
            self.write_noise_handshake_message(noise, outbox)

            if noise.handshake_finished:
                break

            maybe_abort = self.read_noise_handshake_message(noise, inbox)
            if maybe_abort:
                abort_message = maybe_abort
                break

        self.assertIsNotNone(abort_message)
        self.assertIsInstance (abort_message, OpDeliverOnly)
        self.assertEqual(abort_message.args, [syrup.Symbol("abort")])

    def test_correct_handshake(self):
        """ A correct noise handshake is accepted """
        self.remote.setup_session(self.captp_version, self.crypto_version)
        inbox, outbox = self.exchange_outboxes()

        # Setup noise
        noise = NoiseConnection.from_name(self.noise_netlayer.PROTOCOL_NAME)
        noise.set_as_initiator()
        noise.set_keypair_from_private_bytes(
            Keypair.STATIC,
            self.noise_netlayer.static_private_bytes
        )
        noise.set_keypair_from_public_bytes(
            Keypair.REMOTE_STATIC,
            self.remote_static_key
        )
        noise.start_handshake()
        other_message = None
        while not noise.handshake_finished:
            self.write_noise_handshake_message(noise, outbox)
            if noise.handshake_finished:
                break
            maybe_abort = self.read_noise_handshake_message(noise, inbox)
            if maybe_abort is not None:
                other_message = maybe_abort
                break

        self.assertTrue(noise.handshake_finished)
        self.assertIsNone(other_message)

    def test_abort_mid_handshake_is_honoured(self):
        """ Check session is not continued post-abort """
        self.remote.setup_session(self.captp_version, self.crypto_version)
        inbox, outbox = self.exchange_outboxes()

        # Setup noise
        noise = NoiseConnection.from_name(NoiseNetlayer.PROTOCOL_NAME)
        noise.set_as_initiator()
        noise.set_keypair_from_private_bytes(
            Keypair.STATIC,
            self.noise_netlayer.static_private_bytes
        )
        noise.set_keypair_from_public_bytes(
            Keypair.REMOTE_STATIC,
            self.remote_static_key
        )
        noise.start_handshake()
        # Send the abort immediately, then follow up with the handshake
        # message. The handshake message should be ignored.
        abort_msg = OpDeliverOnly(outbox, [syrup.Symbol("abort")])
        self.remote.send_message(abort_msg)
        self.write_noise_handshake_message(noise, outbox)
        # We should expect this not to succeed so don't wait too long
        with self.assertRaises(TimeoutError):
            self.read_noise_handshake_message(noise, inbox, timeout=5)

    def test_providing_payload_in_handshake_is_aborted(self):
        """ Check session is aborted if implementation provides payload in handshake message """
        self.remote.setup_session(self.captp_version, self.crypto_version)
        inbox, outbox = self.exchange_outboxes()

        # Setup noise
        noise = NoiseConnection.from_name(NoiseNetlayer.PROTOCOL_NAME)
        noise.set_as_initiator()
        noise.set_keypair_from_private_bytes(
            Keypair.STATIC,
            self.noise_netlayer.static_private_bytes
        )
        noise.set_keypair_from_public_bytes(
            Keypair.REMOTE_STATIC,
            self.remote_static_key
        )
        noise.start_handshake()
        abort_message = None
        while True:
            noise_message = noise.write_message(b'hello')
            captp_message = OpDeliverOnly(
                outbox,
                [syrup.Symbol("deliver"), noise_message]
            )
            self.remote.send_message(captp_message)

            abort_message = self.read_noise_handshake_message(noise, inbox)
            break

        self.assertIsInstance(abort_message, OpDeliverOnly)
        self.assertEqual(abort_message.args, [syrup.Symbol("abort")])
