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

## TODO: Remove this module when we can rely on python 3.15 as the standard lib
## brings these changes.

import base64

def b32encode(s, padded=True, *args, **kwargs):
    encoded = base64.b32encode(s, *args, **kwargs)
    if not padded:
        encoded = encoded.rstrip(b"=")
    return encoded

def b32decode(s, padded=True, *args, **kwargs):
    # If padded is false, pad s.
    if not padded:
        padding_needed = 8-(len(s) % 8)
        s += "="*padding_needed
    return base64.b32decode(s, *args, **kwargs)

def b64encode(s, padded=True, *args, **kwargs):
    encoded = base64.b64encode(s, *args, **kwargs)
    if not padded:
        encoded = encoded.rstrip(b"=")
    return encoded

def b64decode(s, padded=True, *args, **kwargs):
    if not padded:
        padding_length = 4-(len(s) % 4)
        s += b"="*padding_length
    return base64.b64decode(s, *args, **kwargs)