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

import io
import random

import utils.base64 as base64
from contrib import syrup
from netlayers.base import Netlayer
from utils.ocapn_uris import OCapNPeer, OCapNSturdyref
from utils.captp import CapTPSession
from utils.byte_aligned_varint import ByteAlignedVarint
from utils.captp_types import (
    OpDeliver, OpDeliverOnly, DescImportObject, DescExport, ListenMode,
    DescAnswer, CapTPType, decode_captp_message
)

from noise.connection import NoiseConnection, Keypair
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization

# Not to be confused with Noise's NoiseConnection class
class NoiseCapTPConnection:
    _active: bool

    def __init__(self,
                 transport: CapTPSession,
                 noise: NoiseConnection,
                 local_outbox_refrs,
                 remote_outbox_refr):
        self.transport = transport
        self.noise = noise
        self.local_outbox_refrs = local_outbox_refrs
        self.remote_outbox_refr = remote_outbox_refr
        self._active = True

    @property
    def active(self):
        return self._active and self.transport.active

    def close(self):
        # TODO: GC some stuff too.
        self._active = False
        self.transport.close()

    def send_message(self, message):
        if isinstance(message, CapTPType):
            message = message.to_syrup()
        # Prefix with the byte aligned varint
        prefix = ByteAlignedVarint(len(message)).to_bytes()
        ciphertext = self.noise.encrypt(prefix + message)
        # TODO: Support chunking.
        self.transport.send_message(
            OpDeliverOnly(
                self.remote_outbox_refr,
                [syrup.Symbol("deliver"), ciphertext]
            )
        )

    def receive_message(self, timeout=120) -> CapTPType:
        msg = self.transport.expect_message_to(
            self.local_outbox_refrs,
            timeout=timeout
        )
        assert isinstance(msg, OpDeliverOnly)
        if msg.args[0] == syrup.Symbol("abort"):
            raise Exception("Session aborted")
        elif msg.args[0] == syrup.Symbol("deliver"):
            # TODO: Support chunking.
            plaintext = self.noise.decrypt(msg.args[1])
            plaintext_stream = io.BytesIO(plaintext)
            size = ByteAlignedVarint.from_stream(plaintext_stream)
            plaintext = plaintext_stream.read(int(size))
            message = syrup.syrup_decode(plaintext)
            return decode_captp_message(message)
        else:
            raise Exception("Unknown deliver message", msg)


class NoiseNetlayer(Netlayer):

    PROTOCOL_NAME = b"Noise_XK_25519_AESGCM_SHA256"

    def __init__(self,
                 transport_netlayer: Netlayer,
                 captp_version: str,
                 crypto_version: str,
                 transport_name=syrup.Symbol("noise"),
                 *args, **kwargs):
        self.transport_netlayer = transport_netlayer
        self.transport_name = transport_name
        self.static_keypair = X25519PrivateKey.generate()
        self.sessions = {}

        # This isn't really secure enough, but we're only a test suite.
        self.connector_swiss_num = random.randbytes(32)

        # Save the captp and crypto versions for the transport session
        self.captp_version = captp_version
        self.crypto_version = crypto_version
        return super().__init__(*args, **kwargs)

    def create_new_netlayer(self):
        return NoiseNetlayer(
            self.transport_netlayer.create_new_netlayer(),
            self.captp_version,
            self.crypto_version,
            transport_name=self.transport_name
        )

    @staticmethod
    def derive_transport_peer(ocapn_peer: OCapNPeer) -> OCapNPeer:
        assert ocapn_peer.transport == syrup.Symbol("noise")
        assert ocapn_peer.hints.get("connector")

        connector_sref = OCapNSturdyref.from_uri(ocapn_peer.hints["connector"])
        return connector_sref.peer

    @property
    def static_private_bytes(self):
        return self.static_keypair.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption()
        )

    @property
    def static_public_bytes(self):
        public_key = self.static_keypair.public_key()

        return public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    @property
    def location(self):
        return OCapNPeer(
            self.transport_name,
            base64.b32encode(
                self.static_public_bytes,
                padded=False
            ).decode("ascii").lower(),
            {
                "connector": OCapNSturdyref(
                    self.transport_netlayer.location,
                    self.connector_swiss_num
                ).to_uri()
            }
        )


    def prefix_message(self, message: bytes) -> bytes:
        # TODO: Handle chunking!
        prefix = ByteAlignedVarint(len(message))
        return prefix.to_bytes() + message

    def connect(self, ocapn_peer: OCapNPeer) -> CapTPSession:
        if ocapn_peer in self.sessions:
            session = self.sessions[ocapn_peer]
            if session.active:
                return session, False
            del self.sessions[ocapn_peer]

        # We're making a new connection
        noise_connector_sref = OCapNSturdyref.from_uri(ocapn_peer.hints["connector"])
        transport_peer_loc = noise_connector_sref.peer
        transport_session, is_new = self.transport_netlayer.connect(transport_peer_loc)
        if is_new:
            transport_session.setup_session(self.captp_version, self.crypto_version)

        # Extract noise key from designator
        remote_static_key = base64.b32decode(
            ocapn_peer.designator.upper(),
            padded=False
        )

        # Setup noise
        noise = NoiseConnection.from_name(self.PROTOCOL_NAME)
        noise.set_as_initiator()
        noise.set_keypair_from_private_bytes(
            Keypair.STATIC,
            self.static_private_bytes
        )
        noise.set_keypair_from_public_bytes(
            Keypair.REMOTE_STATIC,
            remote_static_key
        )

        # Fetch the noise connector
        noise_connector_vow = transport_session.fetch_object(
            noise_connector_sref.swiss_num,
            pipeline=True
        )

        # Exchange outboxes
        our_outbox = transport_session.next_import_object
        remote_outbox = transport_session.next_answer
        deliver_outbox = OpDeliver(
            to=noise_connector_vow,
            args=[our_outbox],
            answer_position=remote_outbox.position,
            resolve_me_desc=transport_session.next_import_object,
            listen_mode=ListenMode.SHORTENING_ONLY
        )
        transport_session.send_message(deliver_outbox)

        noise.start_handshake()
        while not noise.handshake_finished:
            # It's time to go through the noise handshake, we're going
            # first since we're the initiator.
            noise_message = noise.write_message()
            our_msg = OpDeliverOnly(remote_outbox, [syrup.Symbol("deliver"), noise_message])
            transport_session.send_message(our_msg)

            if noise.handshake_finished:
                break

            # Read the remote handshake message
            their_message = transport_session.expect_message_to(
                our_outbox.to_desc_export()
            )
            assert len(their_message.args) == 2
            assert their_message.args[0] == syrup.Symbol("deliver")
            noise.read_message(their_message.args[1])

        # We're done with the handshake and the session has been established!
        connection = NoiseCapTPConnection(
            transport_session,
            noise,
            our_outbox.to_desc_export(),
            remote_outbox
        )
        session = CapTPSession(connection, self.location, True)
        self.sessions[ocapn_peer] = session
        return session, True

    def accept(self, ocapn_peer: OCapNPeer, timeout=120) -> CapTPSession:
        noise_connector_sref = OCapNSturdyref.from_uri(ocapn_peer.hints["connector"])
        transport_session = self.transport_netlayer.retrieve_session(
            noise_connector_sref.peer
        )
        if transport_session is None:
            transport_session = self.transport_netlayer.accept(
                noise_connector_sref.peer,
                timeout=timeout
            )
            transport_session.setup_session(self.captp_version, self.crypto_version)

        noise = NoiseConnection.from_name(self.PROTOCOL_NAME)
        noise.set_as_responder()
        noise.set_keypair_from_private_bytes(
            Keypair.STATIC,
            self.static_private_bytes
        )

        # Expect a fetch call to our connector
        inbox_fetch = transport_session.expect_message_to(
            transport_session.bootstrap_object.to_desc_export()
        )
        assert isinstance(inbox_fetch, OpDeliver)
        assert len(inbox_fetch.args) == 2
        assert inbox_fetch.args[0] == syrup.Symbol("fetch")
        assert inbox_fetch.args[1] == self.connector_swiss_num

        noise_connector = transport_session.next_import_object
        noise_connector_refrs = [noise_connector]
        if inbox_fetch.answer_position is not None:
            noise_connector_refrs.append(
                DescAnswer(inbox_fetch.answer_position)
            )

        if inbox_fetch.listen_mode == ListenMode.SHORTENING_OR_SETTLING:
            response = OpDeliverOnly(
                inbox_fetch.resolve_me_desc.to_desc_export(),
                [syrup.Symbol("fulfill"), noise_connector]
            )
            transport_session.send_message(response)

        # Next they'll message our Noise Connector object with their inbox. This
        # might come to the answer (pipelined), or the exported object.
        inbox_deposit_msg = transport_session.expect_message_to(
            noise_connector_refrs
        )
        assert isinstance(inbox_deposit_msg, OpDeliver)
        assert len(inbox_deposit_msg.args) == 1

        remote_outbox = inbox_deposit_msg.args[0]
        local_outbox = transport_session.next_import_object
        # If requested, provide our outbox to them
        if inbox_deposit_msg.listen_mode == ListenMode.SHORTENING_OR_SETTLING:
            response = OpDeliverOnly(
                inbox_deposit_msg.resolve_me_desc.to_desc_export(),
                [syrup.Symbol("fulfill"), local_outbox]
            )
            transport_session.send_message(response)
            # TODO: GC resolve_me_desc

        local_outbox_refrs = [local_outbox.to_desc_export()]
        if inbox_deposit_msg.answer_position is not None:
            local_outbox_refrs.append(inbox_deposit_msg.vow)

        # Now do the Noise handshake (they go first since they initiated)
        noise.start_handshake()
        while not noise.handshake_finished:
            their_message = transport_session.expect_message_to(local_outbox_refrs)
            noise.read_message(their_message.args[1])

            if noise.handshake_finished:
                break

            noise_message = noise.write_message()
            our_msg = OpDeliverOnly(
                remote_outbox.to_desc_export(),
                [syrup.Symbol("deliver"), noise_message]
            )
            transport_session.send_message(our_msg)

        connection = NoiseCapTPConnection(
            transport_session,
            noise,
            local_outbox_refrs,
            remote_outbox.to_desc_export()
        )
        session = CapTPSession(connection, self.location, False)
        self.sessions[ocapn_peer] = session
        return session



