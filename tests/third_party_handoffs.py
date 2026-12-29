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

import hashlib
import time
import random
import string

from contrib.syrup import syrup_encode, Symbol
from utils.test_suite import CapTPTestCase, retry_on_network_timeout
from utils.ocapn_uris import OCapNPeer, OCapNSturdyref
from utils import captp_types

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def random_gift_id():
    return random.randbytes(32)

class HandoffTestCase(CapTPTestCase):
    """ CapTP test case with two netlayer instances for testing handoffs """

    def _generate_two_keypairs(self):
        """ Generate two keypairs to represent those of a session between two peers """
        peer_a_private_key = Ed25519PrivateKey.generate()
        peer_b_private_key = Ed25519PrivateKey.generate()

        peer_a_public_key = captp_types.CapTPPublicKey(peer_a_private_key.public_key())
        peer_b_public_key = captp_types.CapTPPublicKey(peer_b_private_key.public_key())

        return peer_a_public_key, peer_a_private_key, peer_b_public_key, peer_b_private_key


class HandoffRemoteAsReciever(HandoffTestCase):
    """ Third party Handoffs: Receiver """

    @retry_on_network_timeout
    def setUp(self, *args, **kwargs):
        self.other_netlayer = self.netlayer.create_new_netlayer()
        self.e2r_session = None

        # Create a gifter and exporter sessions
        self.g2r_session, is_new = self.netlayer.connect(self.ocapn_peer)
        self.g2r_session.setup_session(self.captp_version, self.crypto_version)

        # Get the greeter
        self.g2r_greeter = self.g2r_session.fetch_object(b"VMDDd1voKWarCe2GvgLbxbVFysNzRPzx")

        # Since we're both the gifter and exporter, let's just mimic a connection
        self.g2e_pubkey, self.g2e_privkey, self.e2g_pubkey, self.e2g_privkey = self._generate_two_keypairs()

    def tearDown(self, *args, **kwargs):
        self.g2r_session.close()
        # e2r_session is created in test methods, may not exist if test fails early
        if self.e2r_session is not None:
            self.e2r_session.close()
        return super().tearDown(*args, **kwargs)

    def make_valid_handoff(self, gift_id=random_gift_id()):
        # This isn't how real IDs are generated, but it's good enough for testing
        gifter_exporter_session_id = hashlib.sha256(b"Gifter <-> exporter session ID").digest()
        gifter_side_id = hashlib.sha256(b"Gifter side ID").digest()

        # Make the handoff give
        handoff_give = captp_types.DescHandoffGive(
            self.g2r_session.remote_public_key,
            self.other_netlayer.location,
            gifter_exporter_session_id,
            gifter_side_id,
            gift_id
        )
        return captp_types.DescSigEnvelope(
            handoff_give,
            self.g2e_privkey.sign(handoff_give.to_syrup())
        )

    def test_valid_handoff_without_prior_connection(self):
        """ Valid handoff give without prior connection """
        signed_handoff_give = self.make_valid_handoff()
        handoff_give = signed_handoff_give.object

        # Send a message to the gifter with the handoff give
        deliver_msg = captp_types.OpDeliverOnly(
            self.g2r_greeter,
            [signed_handoff_give]
        )
        self.g2r_session.send_message(deliver_msg)

        # The receiver should connect to us
        self.e2r_session = self.other_netlayer.accept(self.ocapn_peer)
        self.e2r_session.setup_session(self.captp_version, self.crypto_version)

        # The receiver should then create their own desc:handoff-receive and connect to the exporter
        # Let's wait until we have a message withdrawing the gift from our bootstrap object.
        their_withdraw_gift_msg = self.e2r_session.expect_message_to(
            self.e2r_session.bootstrap_object.to_desc_export()
        )
        self.assertEqual(their_withdraw_gift_msg.args[0], Symbol("withdraw-gift"))

        # Check we've got a signed handoff receive, with a valid signature
        signed_handoff_receive = their_withdraw_gift_msg.args[1]
        self.assertIsInstance(signed_handoff_receive, captp_types.DescSigEnvelope)
        self.assertIsInstance(signed_handoff_receive.object, captp_types.DescHandoffReceive)

        # Check the handoff receive is valid
        handoff_receive = signed_handoff_receive.object
        self.assertEqual(handoff_receive.signed_give.object, handoff_give)

        # We actually already have access to this because we are the gifter, but
        # for good measure, lets get it off the handoff-give like we normally would
        r2g_pubkey = handoff_receive.signed_give.object.receiver_key
        self.assertTrue(signed_handoff_receive.verify(r2g_pubkey))

        # Check the session ID is what we expect it to be
        self.assertEqual(handoff_receive.receiving_session, self.e2r_session.id)

    def test_valid_handoff_with_prior_connection(self):
        """ Valid handoff-give, with prior connection """
        signed_handoff_give = self.make_valid_handoff()
        handoff_give = signed_handoff_give.object

        # Send a message to the greeter with our handoff give.
        deliver_msg = captp_types.OpDeliverOnly(
            self.g2r_greeter,
            [signed_handoff_give]
        )
        self.g2r_session.send_message(deliver_msg)

        # The receiver should connect to us
        self.e2r_session = self.other_netlayer.accept(self.ocapn_peer)
        self.e2r_session.setup_session(self.captp_version, self.crypto_version)

        # The receiver should then create their own desc:handoff-receive and connect to the exporter
        their_withdraw_gift_msg = self.e2r_session.expect_message_to(
            self.e2r_session.bootstrap_object.to_desc_export()
        )
        self.assertEqual(their_withdraw_gift_msg.args[0], Symbol("withdraw-gift"))

        # Check we've got a signed handoff receive, with a valid signature
        signed_handoff_receive = their_withdraw_gift_msg.args[1]
        self.assertIsInstance(signed_handoff_receive, captp_types.DescSigEnvelope)
        self.assertIsInstance(signed_handoff_receive.object, captp_types.DescHandoffReceive)

        # Check the handoff receive is valid
        handoff_receive = signed_handoff_receive.object
        self.assertEqual(handoff_receive.signed_give.object, handoff_give)

        # We actually already have access to this because we are the gifter, but
        # for good measure, lets get it off the handoff-give like we normally would
        r2g_pubkey = handoff_receive.signed_give.object.receiver_key
        self.assertTrue(signed_handoff_receive.verify(r2g_pubkey))

        # Check the session ID is what we expect it to be
        self.assertEqual(handoff_receive.receiving_session, self.e2r_session.id)


class HandoffRemoteAsExporter(HandoffTestCase):
    """ Third party handoffs: Exporter """

    @retry_on_network_timeout
    def setUp(self, *args, **kwargs):
        self.other_netlayer = self.netlayer.create_new_netlayer()

        # Create a gifter and exporter sessions
        self.g2e_session, is_new = self.netlayer.connect(self.ocapn_peer)
        self.g2e_session.setup_session(self.captp_version, self.crypto_version)
        self.r2e_session, is_new = self.other_netlayer.connect(self.ocapn_peer)
        self.r2e_session.setup_session(self.captp_version, self.crypto_version)

        # Since we're both the gifter and exporter, let's just mimic a connection
        self.g2r_pubkey, self.g2r_privkey, self.r2g_pubkey, self.r2g_privkey = self._generate_two_keypairs()

        # Get the greeter
        self.g2e_greeter_refr = self.g2e_session.fetch_object(b"VMDDd1voKWarCe2GvgLbxbVFysNzRPzx")

    def tearDown(self, *args, **kwargs):
        self.g2e_session.close()
        self.r2e_session.close()
        return super().tearDown(*args, **kwargs)

    def make_valid_handoff(self, gift_id=random_gift_id()):
        handoff_give = captp_types.DescHandoffGive(
            self.r2g_pubkey,
            self.ocapn_peer,
            self.g2e_session.id,
            self.g2e_session.our_side_id,
            gift_id
        )
        signed_handoff_give = captp_types.DescSigEnvelope(
            handoff_give,
            self.g2e_session.private_key.sign(handoff_give.to_syrup())
        )

        return signed_handoff_give

    def make_valid_handoff_receive(self, signed_handoff_give):
        handoff_receive = captp_types.DescHandoffReceive(
            self.r2e_session.id,
            self.r2e_session.our_side_id,
            signed_handoff_give
        )
        return captp_types.DescSigEnvelope(
            handoff_receive,
            self.r2g_privkey.sign(handoff_receive.to_syrup())
        )

    def test_valid_handoff(self):
        """ Valid handoff receive, gift already deposited """
        signed_handoff_give = self.make_valid_handoff()
        handoff_give = signed_handoff_give.object

        # Deposit the gift with the exporter
        deposit_gift_msg = captp_types.OpDeliverOnly(
            self.g2e_session.bootstrap_object.to_desc_export(),
            [Symbol("deposit-gift"), handoff_give.gift_id, self.g2e_greeter_refr]
        )
        self.g2e_session.send_message(deposit_gift_msg)

        # Withdraw the gift from the exporter
        signed_handoff_receive = self.make_valid_handoff_receive(signed_handoff_give)
        withdraw_gift_msg = captp_types.OpDeliver(
            self.r2e_session.bootstrap_object.to_desc_export(),
            [Symbol("withdraw-gift"), signed_handoff_receive],
            False,
            self.r2e_session.next_import_object,
            listen_mode=captp_types.ListenMode.SHORTENING_OR_SETTLING
        )
        self.r2e_session.send_message(withdraw_gift_msg)

        resolved_handoff = self.r2e_session.expect_promise_resolution(
            withdraw_gift_msg.exported_resolve_me_desc
        )
        self.assertEqual(resolved_handoff.args[0], Symbol("fulfill"))
        self.assertIsInstance(resolved_handoff.args[1], captp_types.DescImportObject)

    def test_valid_handoff_wait_deposit_gift(self):
        """ Valid handoff receive, sending deposit gift later """
        signed_handoff_give = self.make_valid_handoff()
        handoff_give = signed_handoff_give.object

        # Withdraw the gift from the exporter
        signed_handoff_receive = self.make_valid_handoff_receive(signed_handoff_give)
        withdraw_gift_msg = captp_types.OpDeliver(
            self.r2e_session.bootstrap_object.to_desc_export(),
            [Symbol("withdraw-gift"), signed_handoff_receive],
            False,
            self.r2e_session.next_import_object,
            listen_mode=captp_types.ListenMode.SHORTENING_OR_SETTLING
        )
        self.r2e_session.send_message(withdraw_gift_msg)

        # Deposit the gift with the exporter
        deposit_gift_msg = captp_types.OpDeliverOnly(
            self.g2e_session.bootstrap_object.to_desc_export(),
            [Symbol("deposit-gift"), handoff_give.gift_id, self.g2e_greeter_refr]
        )
        self.g2e_session.send_message(deposit_gift_msg)

        # Wait for a promise to the gifted object
        initial_response = self.r2e_session.expect_message_to(
            withdraw_gift_msg.exported_resolve_me_desc,
            timeout=10
        )
        self.assertEqual(initial_response.args[0], Symbol("fulfill"))

        # Clients may return a promise, or the actual object
        if isinstance(initial_response.args[1], captp_types.DescImportPromise):
            # Send `op:listen` to get notified for the handoff vow resolution
            listen_on_vow_msg = captp_types.OpListen(
                initial_response.args[1].to_desc_export(),
                self.r2e_session.next_import_object,
                listen_mode=captp_types.ListenMode.SHORTENING_OR_SETTLING
            )
            self.r2e_session.send_message(listen_on_vow_msg)
            second_response = self.r2e_session.expect_promise_resolution(
                listen_on_vow_msg.exported_resolve_me_desc
            )
            self.assertEqual(second_response.args[0], Symbol("fulfill"))
            resolved_handoff = second_response.args[1]
        else:
            resolved_handoff = initial_response.args[1]

        self.assertIsInstance(resolved_handoff, captp_types.DescImportObject)

    def test_handoff_withdraw_twice(self):
        """ Handoff cannot be used twice to withdraw the same gift """
        signed_handoff_give = self.make_valid_handoff()
        handoff_give = signed_handoff_give.object

        # Deposit the gift with the exporter
        deposit_gift_msg = captp_types.OpDeliverOnly(
            self.g2e_session.bootstrap_object.to_desc_export(),
            [Symbol("deposit-gift"), handoff_give.gift_id, self.g2e_greeter_refr]
        )
        self.g2e_session.send_message(deposit_gift_msg)

        # Withdraw the gift from the exporter (first time)
        signed_handoff_receive = self.make_valid_handoff_receive(signed_handoff_give)
        withdraw_gift_msg = captp_types.OpDeliver(
            self.r2e_session.bootstrap_object.to_desc_export(),
            [Symbol("withdraw-gift"), signed_handoff_receive],
            False,
            self.r2e_session.next_import_object,
            listen_mode=captp_types.ListenMode.SHORTENING_OR_SETTLING
        )
        self.r2e_session.send_message(withdraw_gift_msg)

        # Check that the handoff was successful (so far, so normal)
        resolved_handoff = self.r2e_session.expect_promise_resolution(
            withdraw_gift_msg.exported_resolve_me_desc
        )
        self.assertEqual(resolved_handoff.args[0], Symbol("fulfill"))
        self.assertIsInstance(resolved_handoff.args[1], captp_types.DescImportObject)

        # Now lets try and withdraw the gift again. This MUST fail we need to
        # deposit the gift again, so we can withdraw it again.
        withdraw_gift_msg.resolve_me_desc = self.r2e_session.next_import_object
        self.r2e_session.send_message(withdraw_gift_msg)

        # This is *expected* to timeout, so give it enough time that if it were
        # to retrieve the gift again, we'll catch that, but not so long we take
        # ages in the succeess case.
        with self.assertRaises(TimeoutError):
            self.r2e_session.expect_promise_resolution(
                withdraw_gift_msg.exported_resolve_me_desc,
                timeout=5
            )

    def test_handoff_receive_invalid_signature(self):
        """ Reject handoff-receive with invalid signature """
        signed_handoff_give = self.make_valid_handoff()
        handoff_give = signed_handoff_give.object

        # Deposit the gift with the exporter
        deposit_gift_msg = captp_types.OpDeliverOnly(
            self.g2e_session.bootstrap_object.to_desc_export(),
            [Symbol("deposit-gift"), handoff_give.gift_id, self.g2e_greeter_refr]
        )
        self.g2e_session.send_message(deposit_gift_msg)

        # Withdraw the gift from the exporter (first time)
        signed_handoff_receive = self.make_valid_handoff_receive(signed_handoff_give)

        # Change the certificate to be invalid
        signed_handoff_receive.signature = self.g2r_privkey.sign(b"this signature is invalid")
        withdraw_gift_msg = captp_types.OpDeliver(
            self.r2e_session.bootstrap_object.to_desc_export(),
            [Symbol("withdraw-gift"), signed_handoff_receive],
            False,
            self.r2e_session.next_import_object,
            listen_mode=captp_types.ListenMode.SHORTENING_OR_SETTLING
        )
        self.r2e_session.send_message(withdraw_gift_msg)

        # Check that we didn't get a successful handoff.
        resolved_handoff = self.r2e_session.expect_promise_resolution(withdraw_gift_msg.exported_resolve_me_desc)
        self.assertEqual(resolved_handoff.args[0], Symbol("break"))


class HandoffRemoteAsGifter(HandoffTestCase):
    """ Third party handoffs: Gifter """

    @retry_on_network_timeout
    def setUp(self, *args, **kwargs):
        self.other_netlayer = self.netlayer.create_new_netlayer()

        # Create a gifter and exporter sessions
        self.r2g_session, is_new = self.netlayer.connect(self.ocapn_peer)
        self.r2g_session.setup_session(self.captp_version, self.crypto_version)
        self.e2g_session, is_new = self.other_netlayer.connect(self.ocapn_peer)
        self.e2g_session.setup_session(self.captp_version, self.crypto_version)

        # Since we're both the gifter and exporter, let's just mimic a connection
        self.r2e_pubkey, self.r2e_privkey, self.e2r_pubkey, self.e2r_privkey = self._generate_two_keypairs()

        # Get the greeter
        self.r2g_sturdyref_enlivener = self.r2g_session.fetch_object(b"gi02I1qghIwPiKGKleCQAOhpy3ZtYRpB")

    def tearDown(self, *args, **kwargs):
        self.r2g_session.close()
        self.e2g_session.close()
        return super().tearDown(*args, **kwargs)

    def random_sturdyref(self, session) -> OCapNSturdyref:
        charset = string.ascii_letters + string.digits
        swiss_num = "".join(random.choices(charset, k=32))
        return OCapNSturdyref(
            session.location,
            swiss_num.encode("ascii")
        )

    def test_provides_valid_handoff_give(self):
        """ Gifter correclty performs handoff and sends valid handoff-give """
        # Message the sturdyref enlivener getting them to enliven an object on
        # the exporter <-> gifter session
        sturdyref = self.random_sturdyref(self.e2g_session)
        enliven_msg = captp_types.OpDeliver(
            self.r2g_sturdyref_enlivener,
            [sturdyref.to_syrup_record()],
            False,
            self.r2g_session.next_import_object,
            listen_mode=captp_types.ListenMode.SHORTENING_OR_SETTLING
        )
        self.r2g_session.send_message(enliven_msg)

        # Now expect the message to get the object
        fetch_object_msg = self.e2g_session.expect_message_to(
            self.e2g_session.bootstrap_object.to_desc_export()
        )
        self.assertIsInstance(fetch_object_msg, captp_types.OpDeliver)
        self.assertEqual(fetch_object_msg.args[0], Symbol("fetch"))
        self.assertEqual(fetch_object_msg.args[1], sturdyref.swiss_num)

        fetch_object_reply = captp_types.OpDeliverOnly(
            fetch_object_msg.exported_resolve_me_desc,
            [Symbol("fulfill"), self.e2g_session.next_import_object]
        )
        self.e2g_session.send_message(fetch_object_reply)

        # The deposit gift and the handoff-give could happen in any other, since
        # we're working in a single threaded environment, we'll look for one
        # and then if that fails look for the other.
        expected_gift_deposit_msg = None
        expected_handoff_give_reply = None
        elapsed_time = 0
        while expected_gift_deposit_msg is None or expected_handoff_give_reply is None:
            start_time = time.time()
            if expected_gift_deposit_msg is None:
                try:
                    expected_gift_deposit_msg = self.e2g_session.expect_message_to(
                        self.e2g_session.bootstrap_object.to_desc_export(),
                        timeout=5
                    )
                except TimeoutError:
                    pass
            if expected_handoff_give_reply is None:
                try:
                    expected_handoff_give_reply = self.r2g_session.expect_promise_resolution(
                        enliven_msg.exported_resolve_me_desc,
                        timeout=5
                    )
                except TimeoutError:
                    pass
            elapsed_time += time.time() - start_time
            if elapsed_time >= 60:
                raise TimeoutError()

        # Get the gift that should be deposited at the exporter
        self.assertEqual(expected_gift_deposit_msg.args[0], Symbol("deposit-gift"))
        deposited_gift_id = expected_gift_deposit_msg.args[1]

        # Now we've provided the object, the reply to our original message should be a handoff-give
        self.assertEqual(expected_handoff_give_reply.args[0], Symbol("fulfill"))

        maybe_signed_handoff_give = expected_handoff_give_reply.args[1]
        self.assertIsInstance(maybe_signed_handoff_give, captp_types.DescSigEnvelope)
        maybe_handoff_give = maybe_signed_handoff_give.object
        self.assertIsInstance(maybe_handoff_give, captp_types.DescHandoffGive)
        handoff_give = maybe_handoff_give

        self.assertEqual(handoff_give.receiver_key, self.r2g_session.public_key)
        self.assertEqual(handoff_give.exporter_location, self.e2g_session.location)
        self.assertEqual(handoff_give.session, self.e2g_session.id)
        self.assertEqual(handoff_give.gifter_side, self.e2g_session.their_side_id)
        self.assertEqual(handoff_give.gift_id, deposited_gift_id)

        # Send GC operations for both messages we got.
        for op in expected_gift_deposit_msg.gc_ops():
            self.e2g_session.send_message(op)
        for op in expected_handoff_give_reply.gc_ops():
            self.r2g_session.send_message(op)
