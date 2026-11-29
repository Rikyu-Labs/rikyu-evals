<!-- WHY: document independently authored public TLS fixture material and regeneration. -->
# Synthetic TLS fixtures

Authored 2026-11-15 from AC-01.5/01.6 and NC-63..65 only. These certificates and unencrypted keys are public test data with no production use. The private signing CA key is discarded. `generate.py` documents their independent construction; normal tests consume committed PEM files without invoking any certificate tooling. Valid certificates end in 2100; the expired certificate ended in 2001. No OS trust store is modified.
