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

import utils.base64 as base64
from contrib import syrup
from netlayers.base import Netlayer
from netlayers.noise import NoiseNetlayer
from utils.ocapn_uris import OCapNPeer, OCapNSturdyref
from utils.captp import CapTPSession
from utils.byte_aligned_varint import ByteAlignedVarint
from utils.captp_types import (
    OpDeliver, OpDeliverOnly, DescImport, DescImportObject, DescImportPromise,
    DescExport, ListenMode, DescAnswer, CapTPType, decode_captp_message
)

class RelayConnection:

    def __init__(self,
                 transport_session: CapTPSession,
                 inbound_deliver: DescExport | list[DescExport | DescAnswer],
                 outbound_deliver: DescImportObject | DescAnswer):
        self.transport_session = transport_session
        self.inbound_deliver = inbound_deliver
        self.outbound_deliver = outbound_deliver
        self._active = True

    @property
    def active(self):
        return self._active and self.transport_session.active

    def close(self):
        self._active = False
        # TODO: Abort both inbound and outbound delivers
        self.transport_session.close()

    def send_message(self, message):
        if isinstance(message, CapTPType):
            message = message.to_syrup()
        deliver_msg = OpDeliverOnly(
            to=self.outbound_deliver,
            args=[syrup.Symbol("deliver"), message]
        )
        self.transport_session.send_message(deliver_msg)

    def receive_message(self, timeout=10) -> CapTPType:
        msg = self.transport_session.expect_message_to(
            self.inbound_deliver,
            timeout=timeout
        )
        assert isinstance(msg, OpDeliverOnly)
        assert len(msg.args) >= 1
        if msg.args[0] == syrup.Symbol("abort"):
            self._active = False
            return None
        elif msg.args[0] == syrup.Symbol("deliver"):
            assert len(msg.args) == 2
            msg = syrup.syrup_decode(msg.args[1])
            return decode_captp_message(msg)
        else:
            raise Exception("Inbound deliver got unexpected message", msg)

class UnderlayNetlayer(Netlayer):

    def __init__(self,
                 transport_netlayer: Netlayer,
                 captp_version: str,
                 crypto_version: str,
                 account_provider: OCapNSturdyref,
                 *args, **kwargs):

        self.transport_netlayer = transport_netlayer
        self.captp_version = captp_version
        self.crypto_version = crypto_version
        self.account_provider = account_provider
        self.sessions = {}

        # To cache an account
        self._endpoint_sref = None
        self._controller_sref = None
        self._relay_server_session = None
        self._session_listener = None

        # Check we're actually able to communicate with the account provider
        assert account_provider.peer.transport == transport_netlayer.location.transport

        return super().__init__(*args, **kwargs)

    def create_new_netlayer(self):
        return UnderlayNetlayer(
            self.transport_netlayer.create_new_netlayer(),
            self.captp_version,
            self.crypto_version,
            self.account_provider
        )

    @property
    def location(self):
        endpoint, _ = self.get_or_create_relay_account()
        # The designator is a syrup encoded list containing the relay server's:
        #       [designator, transport, swiss-num]
        designator = syrup.syrup_encode([
            endpoint.peer.designator,
            endpoint.peer.transport,
            endpoint.swiss_num
        ])
        return OCapNPeer(
            syrup.Symbol("underlay"),
            base64.b32encode(designator, padded=False).decode("ascii").lower(),
            endpoint.peer.hints
        )

    def get_or_create_relay_server_session(self, timeout=30):
        if self._relay_server_session and self._relay_server_session.active:
            return self._relay_server_session

        _, controller = self.get_or_create_relay_account(timeout=timeout)
        self._relay_server_session, is_new = self.transport_netlayer.connect(
            controller.peer
        )
        if is_new:
            self._relay_server_session.setup_session(
                self.captp_version,
                self.crypto_version
            )
        return self._relay_server_session

    def get_or_create_relay_account(self, timeout=30) -> list[OCapNSturdyref, OCapNSturdyref]:
        """ Creates new relay account on the relay server """
        # If we've already created an account, return that
        if self._endpoint_sref and self._controller_sref:
            return self._endpoint_sref, self._controller_sref

        relay_server_session, is_new = self.transport_netlayer.connect(
            self.account_provider.peer
        )
        if is_new:
            relay_server_session.setup_session(
                self.captp_version,
                self.crypto_version
            )
        account_provider_refr = relay_server_session.fetch_object(
            self.account_provider.swiss_num,
            pipeline=True
        )
        make_account_resolver = relay_server_session.next_import_object
        make_account_msg = OpDeliver(
            to=account_provider_refr,
            args=[],
            answer_position=None,
            resolve_me_desc=make_account_resolver,
            listen_mode=ListenMode.SHORTENING_OR_SETTLING
        )
        relay_server_session.send_message(make_account_msg)
        account_response = relay_server_session.expect_promise_resolution(
            make_account_resolver.to_desc_export(),
            timeout=timeout
        )
        assert isinstance(account_response, OpDeliverOnly)
        assert len(account_response.args) == 2
        assert account_response.args[0] == syrup.Symbol("fulfill")
        assert len(account_response.args[1]) == 2
        endpoint, controller = account_response.args[1]
        if isinstance(endpoint, DescImportPromise):
            endpoint = relay_server_session.listen_for_answer(endpoint)
        if isinstance(controller, DescImportPromise):
            controller = relay_server_session.listen_for_answer(controller)
        assert isinstance(endpoint, OCapNSturdyref)
        assert isinstance(controller, OCapNSturdyref)
        self._endpoint_sref = endpoint
        self._controller_sref = controller
        return self._endpoint_sref, self._controller_sref

    def register_listener(self, timeout=30, controller=None) -> DescExport:
        if self._session_listener:
            return self._session_listener

        controller_session = self.get_or_create_relay_server_session(
            timeout=timeout
        )
        if controller is None:
            _, controller_sref = self.get_or_create_relay_account()
            controller = controller_session.fetch_object(
                controller_sref.swiss_num,
                pipeline=True
            )
        listener = controller_session.next_import_object
        register_listener_msg = OpDeliverOnly(
            to=controller,
            args=[syrup.Symbol("set-session-listener"), listener]
        )
        controller_session.send_message(register_listener_msg)
        self._session_listener = listener.to_desc_export()
        return self._session_listener

    def connect(self, ocapn_peer: OCapNPeer) -> list[CapTPSession, bool]:
        assert ocapn_peer.transport == syrup.Symbol("underlay")

        if ocapn_peer in self.sessions:
            session = self.sessions[ocapn_peer]
            if session.active:
                return self.sessions[ocapn_peer], False
            del self.sessions[ocapn_peer]

        session = self.get_or_create_relay_server_session()
        _, controller = self.get_or_create_relay_account()
        controller_refr = session.fetch_object(
            controller.swiss_num,
            pipeline=True
        )

        inbound_deliver = session.next_import_object
        outbound_deliver = session.next_answer
        connection_msg = OpDeliver(
            to=controller_refr,
            args=[syrup.Symbol("connect"), ocapn_peer, inbound_deliver],
            answer_position=outbound_deliver.position,
            resolve_me_desc=session.next_import_object,
            listen_mode=ListenMode.SHORTENING_ONLY
        )
        session.send_message(connection_msg)
        connection = RelayConnection(
            session,
            inbound_deliver.to_desc_export(),
            outbound_deliver
        )
        captp_session = CapTPSession(connection, self.location, True)
        self.sessions[ocapn_peer] = captp_session
        return captp_session, True


    def accept(self, ocapn_peer: OCapNPeer, timeout=30) -> CapTPSession:
        assert ocapn_peer.transport == syrup.Symbol("underlay")

        session = self.get_or_create_relay_server_session(timeout=timeout)
        listener = self.register_listener(timeout=timeout)
        incoming_session = session.expect_message_to(listener, timeout=timeout)
        assert isinstance(incoming_session, OpDeliver)
        assert len(incoming_session.args) == 2
        assert incoming_session.args[0] == syrup.Symbol("incoming-session")
        assert isinstance(incoming_session.args[1], DescImport)

        inbound_deliver = session.next_import_object
        if incoming_session.listen_mode == ListenMode.SHORTENING_OR_SETTLING:
            response = OpDeliverOnly(
                incoming_session.resolve_me_desc.to_desc_export(),
                [syrup.Symbol("fulfill"), inbound_deliver]
            )
            session.send_message(response)
        elif incoming_session.listen_mode != ListenMode.SETTLING_ONLY:
            session.close()
            raise Exception("Unexpected listen-mode on op:deliver", incoming_session)

        inbound_deliver_refrs = [inbound_deliver.to_desc_export()]
        if incoming_session.answer_position is not None:
            inbound_deliver_refrs.append(DescAnswer(
                incoming_session.answer_position
            ))

        # It should not be a local promsie, but just in case.
        outbound_deliver = incoming_session.args[1]
        if isinstance(outbound_deliver, DescImportPromise):
            outbound_deliver = session.listen_for_answer(
                outbound_deliver,
                timeout=timeout
            )

        connection = RelayConnection(
            session,
            inbound_deliver_refrs,
            outbound_deliver.to_desc_export()
        )
        session = CapTPSession(connection, self.location, False)
        self.sessions[ocapn_peer] = session
        return session

class RelayNetlayer(NoiseNetlayer):

    def __init__(self,
                 transport_netlayer: Netlayer,
                 captp_version: str,
                 crypto_version: str,
                 account_provider: OCapNSturdyref,
                 *args, **kwargs):

        # The relay netlayer is just the Noise netlayer using the underlay
        # netlayer as it's transport. The underlay netlayer takes in another
        # netlayer for the actual transport.
        underlay = UnderlayNetlayer(
            transport_netlayer,
            captp_version,
            crypto_version,
            account_provider=account_provider
        )
        return super().__init__(
            underlay,
            captp_version,
            crypto_version,
            transport_name=syrup.Symbol("relay"),
            *args,
            **kwargs
        )
