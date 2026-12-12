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

class ByteAlignedVarint(int):

    def to_bytes(self) -> bytes:
        bits = self.bit_length()
        if bits < 7:
            return super().to_bytes(1)
        # Set the prefix to the number of bytes needed, and set the first bit to
        # 1. The addition of 7 ensures we round up to the nearest 8 bytes
        bytes_needed = int((bits + 7) / 8)
        prefix = bytes_needed | 0x80
        return prefix.to_bytes(1) + super().to_bytes(bytes_needed, 'little')

    @classmethod
    def from_stream(cls, stream: io.BytesIO):
        prefix = int.from_bytes(stream.read(1))
        if not prefix >> 7:
            # It's just the number itself, no prefix.
            return cls(prefix)
        # Remove the leading 1 bit.
        bytes_needed = prefix & 127
        data = stream.read(bytes_needed)
        return cls(int.from_bytes(data, 'little'))

    @classmethod
    def from_bytes(cls, encoded: bytes):
        stream = io.BytesIO(encoded)
        return cls.from_stream(stream)