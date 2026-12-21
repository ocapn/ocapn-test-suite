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
from utils.test_suite import CapTPTestCase
from utils.ocapn_uris import OCapNSturdyref, OCapNPeer
from contrib import syrup

# Largely the relay is tested by the noise tests. While the relay
# has moving parts to it, we have no direct communication with the
# other side so the amount of things we can test is pretty limited.
class RelayNetlayerTest(CapTPTestCase):

    def setUp(self):
        if self.ocapn_peer.transport == syrup.Symbol("relay"):
            return
        raise unittest.SkipTest("Does not support the relay")

    def tearDown(self):
        # Nothing to tear down either.
        pass

    def test_underlay_locator(self):
        """ Test underlay locator has properly formatted designator and transport """
        conneector_sref = self.ocapn_peer.hints.get("connector")
        self.assertIsNotNone(conneector_sref)

        conneector_sref = OCapNSturdyref.from_uri(conneector_sref)
        underlay_locator = conneector_sref.peer
        self.assertEqual(underlay_locator.transport, syrup.Symbol("underlay"))

        designator = underlay_locator.designator.upper()
        decoded_designator = base64.b32decode(designator, padded=False)
        decoded_designator = syrup.syrup_decode(decoded_designator)
        self.assertIsInstance(decoded_designator, list)
        self.assertEqual(len(decoded_designator), 3)
        # transport
        self.assertIsInstance(decoded_designator[1], syrup.Symbol)
        # swiss-num
        self.assertIsInstance(decoded_designator[2], (bytes, bytearray))