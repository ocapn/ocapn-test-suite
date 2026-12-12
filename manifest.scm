(use-modules (guix packages))

(specifications->manifest
 (list "python" "python-stem" "python-cryptography" "tor"
       "python-noiseprotocol"))