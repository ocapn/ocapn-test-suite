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

import urllib.parse

import utils.base64 as base64
from contrib.syrup import Symbol, Record, syrup_encode, SyrupEncodable

BASE64_URL_ALTCHARS = b"-_"

class OCapNURI(SyrupEncodable):

    def to_syrup(self):
        return syrup_encode(self.to_syrup_record())


class OCapNPeer(OCapNURI):
    """ <ocapn-peer transport address hints> """

    def __init__(self, transport: Symbol, designator: str, hints):
        self.transport = transport
        self.designator = designator
        self.hints = hints

    def __eq__(self, other):
        return isinstance(other, OCapNPeer) and self.to_syrup() == other.to_syrup()

    def __hash__(self):
        return hash((self.transport, self.designator))

    def __str__(self):
        return self.to_uri()

    def __repr__(self):
        return "<ocapn-peer %s>" % str(self)

    @property
    def netloc(self):
        return ".".join([self.designator, str(self.transport)])

    @property
    def query(self):
        return urllib.parse.urlencode(self.hints, doseq=True) if self.hints else ""

    @classmethod
    def from_parsed_uri(cls, uri: urllib.parse.ParseResult):
        assert uri.scheme == "ocapn"
        hints = urllib.parse.parse_qsl(uri.query, strict_parsing=True)
        designator, transport = uri.netloc.rsplit(".", 1)
        return cls(Symbol(transport), designator, dict(hints))

    @classmethod
    def from_uri(cls, uri: str):
        """ Converts from the URI format ocapn://<address>.<transport> """
        parsed = urllib.parse.urlparse(uri)
        return cls.from_parsed_uri(parsed)

    @classmethod
    def from_syrup_record(cls, record: Record):
        assert record.label == Symbol("ocapn-peer")
        assert len(record.args) == 3
        return cls(*record.args)

    def to_syrup_record(self) -> Record:
        return Record(
            Symbol("ocapn-peer"),
            [self.transport, self.designator, self.hints]
        )

    def to_uri(self) -> str:
        return urllib.parse.urlunparse(("ocapn", self.netloc, "", "", self.query, ""))


class OCapNSturdyref(OCapNURI):
    """ <ocapn-sturdyref ocapn-peer swiss-num> """

    def __init__(self, peer, swiss_num):
        self.peer = peer
        self.swiss_num = swiss_num

    def __eq__(self, other):
        return isinstance(other, OCapNSturdyref) and self.to_syrup() == other.to_syrup()

    def __str__(self):
        return self.to_uri()

    def __repr__(self):
        return "<ocapn-sturdyref %s>" % str(self)

    @classmethod
    def from_uri(cls, uri: str):
        """ Converts from the URI format <ocapn-peer>/s/<swiss-num> """
        parsed = urllib.parse.urlparse(uri)
        assert parsed.path.startswith("/s/")
        peer = OCapNPeer.from_parsed_uri(parsed)
        encoded_swiss_num = parsed.path[3:].encode("ascii")
        swiss_num = base64.b64decode(
            encoded_swiss_num,
            altchars=BASE64_URL_ALTCHARS,
            padded=False
        )
        return cls(peer, swiss_num)

    @classmethod
    def from_syrup_record(cls, record: Record):
        assert record.label == Symbol("ocapn-sturdyref")
        assert len(record.args) == 2
        peer = OCapNPeer.from_syrup_record(record.args[0])
        return cls(peer, record.args[1])

    def to_syrup_record(self) -> Record:
        return Record(
            Symbol("ocapn-sturdyref"),
            [self.peer.to_syrup_record(), self.swiss_num]
        )

    def to_uri(self):
        encoded_swiss_num = base64.b64encode(
            self.swiss_num,
            altchars=BASE64_URL_ALTCHARS,
            padded=False
        ).decode("ascii")

        return urllib.parse.urlunparse(
            # (scheme, netloc, path, params, query, fragment)
            ("ocapn", self.peer.netloc, f"/s/{encoded_swiss_num}", "", self.peer.query, "")
        )
